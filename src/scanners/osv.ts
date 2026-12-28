import { z } from 'zod';
import type { Finding, Scanner, ScannerOutput, Severity } from '../core/types.js';
import { commandVersion, parseJsonOutput, run, stderrTail } from '../lib/exec.js';
import { stableId } from '../lib/hash.js';
import { toRelative } from '../lib/paths.js';
import { normalizeCwe, truncate } from '../lib/text.js';
import { compareVersions, recommendFix } from '../lib/versions.js';
import { findManifests } from './manifests.js';

const TOOL = 'osv-scanner';

/** Códigos de saída do osv-scanner. */
const EXIT = { clean: 0, vulnerabilitiesFound: 1, noPackagesFound: 128 } as const;

// ─── Esquemas da saída JSON ──────────────────────────────────────────────────

const vulnerabilitySchema = z.object({
  id: z.string(),
  summary: z.string().optional(),
  details: z.string().optional(),
  aliases: z.array(z.string()).nullish(),
  affected: z
    .array(
      z.object({
        package: z.object({ name: z.string(), ecosystem: z.string() }).optional(),
        ranges: z.array(z.object({ events: z.array(z.record(z.string(), z.unknown())) })).nullish(),
      }),
    )
    .nullish(),
  database_specific: z.record(z.string(), z.unknown()).nullish(),
  references: z.array(z.object({ url: z.string() })).nullish(),
});

const groupSchema = z.object({
  ids: z.array(z.string()),
  aliases: z.array(z.string()).nullish(),
  max_severity: z.string().nullish(),
});

const packageSchema = z.object({
  package: z.object({ name: z.string(), version: z.string().optional(), ecosystem: z.string() }),
  vulnerabilities: z.array(vulnerabilitySchema).nullish(),
  groups: z.array(groupSchema).nullish(),
});

const outputSchema = z.object({
  results: z
    .array(z.object({ source: z.object({ path: z.string() }), packages: z.array(z.unknown()).nullish() }))
    .nullish(),
});

type Vulnerability = z.infer<typeof vulnerabilitySchema>;
type OsvPackage = z.infer<typeof packageSchema>;

/** Um grupo reúne ids que são o mesmo problema (ex.: GHSA-x e CVE-y). */
interface VulnerabilityGroup {
  readonly ids: readonly string[];
  readonly aliases: readonly string[];
  readonly maxSeverity?: string;
}

// ─── Gravidade ───────────────────────────────────────────────────────────────

/** Converte nota CVSS (0–10) na escala de severidade. */
export function severityFromCvss(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

const SEVERITY_BY_LABEL: Readonly<Record<string, Severity>> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
};

function severityFromLabels(vulns: readonly Vulnerability[]): Severity | undefined {
  for (const vuln of vulns) {
    const label = vuln.database_specific?.severity;
    const severity = typeof label === 'string' ? SEVERITY_BY_LABEL[label.toUpperCase()] : undefined;
    if (severity) return severity;
  }
  return undefined;
}

/** Usa a nota CVSS do grupo; sem nota, o rótulo do advisory; sem nada, "medium". */
function groupSeverity(group: VulnerabilityGroup, members: readonly Vulnerability[]): Severity {
  const score = Number.parseFloat(group.maxSeverity ?? '');
  if (Number.isFinite(score)) return severityFromCvss(score);
  return severityFromLabels(members) ?? 'medium';
}

// ─── Extração de dados ───────────────────────────────────────────────────────

function fixedVersionsFor(vulns: readonly Vulnerability[], packageName: string): string[] {
  const fixed = vulns
    .flatMap((vuln) => vuln.affected ?? [])
    .filter((affected) => !affected.package || affected.package.name === packageName)
    .flatMap((affected) => affected.ranges ?? [])
    .flatMap((range) => range.events)
    .map((event) => event.fixed)
    .filter((version): version is string => typeof version === 'string');

  return [...new Set(fixed)].sort(compareVersions);
}

function cweIdsOf(vulns: readonly Vulnerability[]): string[] {
  const ids = vulns.flatMap((vuln) => {
    const cweIds = vuln.database_specific?.cwe_ids;
    return Array.isArray(cweIds) ? cweIds.filter((id): id is string => typeof id === 'string') : [];
  });
  return normalizeCwe(ids);
}

/** Prefere o id GHSA (descrições melhores), depois CVE, depois o primeiro. */
function pickPrimary(vulns: readonly Vulnerability[]): Vulnerability | undefined {
  return (
    vulns.find((v) => v.id.startsWith('GHSA-')) ?? vulns.find((v) => v.id.startsWith('CVE-')) ?? vulns[0]
  );
}

/** Usa os grupos do OSV; versões antigas não agrupam, então cada vulnerabilidade vira um grupo. */
function groupsOf(pkg: OsvPackage, vulns: readonly Vulnerability[]): VulnerabilityGroup[] {
  if (pkg.groups?.length) {
    return pkg.groups.map((group) => ({
      ids: group.ids,
      aliases: group.aliases ?? [],
      maxSeverity: group.max_severity ?? undefined,
    }));
  }
  return vulns.map((vuln) => ({ ids: [vuln.id], aliases: vuln.aliases ?? [] }));
}

// ─── Montagem dos achados ────────────────────────────────────────────────────

function toFinding(
  pkg: OsvPackage,
  group: VulnerabilityGroup,
  members: readonly Vulnerability[],
  file: string,
): Finding | undefined {
  const primary = pickPrimary(members);
  if (!primary) return undefined;

  const { name, ecosystem } = pkg.package;
  const version = pkg.package.version ?? '?';
  const fixedVersions = fixedVersionsFor(members, name);
  const aliases = new Set([...group.ids, ...group.aliases, ...members.flatMap((m) => m.aliases ?? [])]);
  aliases.delete(primary.id);

  return {
    id: stableId(TOOL, primary.id, file, ecosystem, name, version),
    tool: TOOL,
    kind: 'dependency',
    ruleId: primary.id,
    title: `${name}@${version}: ${primary.summary ?? primary.id}`,
    message: truncate(primary.summary ?? primary.details ?? primary.id, 500),
    severity: groupSeverity(group, members),
    location: { file },
    cwe: cweIdsOf(members),
    references: (primary.references ?? []).map((ref) => ref.url).slice(0, 5),
    package: {
      name,
      version,
      ecosystem,
      fixedVersions,
      recommendedFix: recommendFix(version, fixedVersions),
    },
    aliases: [...aliases].sort(),
  };
}

function findingsForPackage(pkg: OsvPackage, file: string): Finding[] {
  const vulns = pkg.vulnerabilities ?? [];
  return groupsOf(pkg, vulns).flatMap((group) => {
    const members = vulns.filter((vuln) => group.ids.includes(vuln.id));
    return toFinding(pkg, group, members, file) ?? [];
  });
}

export function parseOsvOutput(json: unknown, target: string): ScannerOutput {
  const output = outputSchema.parse(json);
  const findings: Finding[] = [];
  const incomplete: string[] = [];

  for (const result of output.results ?? []) {
    const file = toRelative(target, result.source.path);

    for (const raw of result.packages ?? []) {
      const parsed = packageSchema.safeParse(raw);
      if (parsed.success) {
        findings.push(...findingsForPackage(parsed.data, file));
      } else {
        incomplete.push(
          `pacote descartado em ${file} (formato inesperado): ${parsed.error.issues[0]?.message}`,
        );
      }
    }
  }

  return { findings, warnings: [], incomplete };
}

// ─── Scanner ─────────────────────────────────────────────────────────────────

/**
 * O OSV-Scanner lê lockfiles. Sem nenhum, "0 vulnerabilidades" só é verdade se
 * o projeto realmente não tem dependências; se houver manifesto (package.json,
 * pom.xml…), as dependências NÃO foram analisadas e a análise está incompleta.
 */
async function withoutLockfile(target: string): Promise<ScannerOutput> {
  const { manifests, exhaustive } = await findManifests(target);
  if (manifests.length > 0) {
    return {
      findings: [],
      warnings: [],
      incomplete: [
        `dependências não analisadas: ${manifests.join(', ')} sem lockfile legível ` +
          '(gere um, ex.: npm install --package-lock-only)',
      ],
    };
  }
  if (!exhaustive) {
    return {
      findings: [],
      warnings: [],
      incomplete: [
        'não foi possível confirmar que o projeto não tem dependências (pastas ilegíveis ou grandes demais)',
      ],
    };
  }
  return { findings: [], warnings: ['nenhum manifesto de dependências encontrado'], incomplete: [] };
}

function argsFor(majorVersion: number): string[] {
  const common = ['--recursive', '--format', 'json', '.'];
  return majorVersion >= 2 ? ['scan', 'source', ...common] : common;
}

export function createOsvScanner(): Scanner {
  let majorVersion = 2;

  return {
    name: TOOL,
    installHint:
      'baixe o binário em https://github.com/google/osv-scanner/releases   (ou: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest)',

    async version({ untrustedRoots }) {
      const version = await commandVersion(
        TOOL,
        (stdout) => /\d+\.\d+\.\d+/.exec(stdout)?.[0],
        untrustedRoots,
      );
      if (version) majorVersion = Number.parseInt(version, 10);
      return version;
    },

    async scan({ target, untrustedRoots, timeoutMs }) {
      const result = await run(TOOL, argsFor(majorVersion), { cwd: target, untrustedRoots, timeoutMs });

      if (result.code === EXIT.noPackagesFound) return withoutLockfile(target);
      if (result.code !== EXIT.clean && result.code !== EXIT.vulnerabilitiesFound) {
        throw new Error(`${TOOL} falhou (exit ${result.code}): ${stderrTail(result)}`);
      }
      return parseOsvOutput(parseJsonOutput(TOOL, result), target);
    },
  };
}
