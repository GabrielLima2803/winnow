import { stat } from 'node:fs/promises';
import path from 'node:path';
import { errorMessage } from '../lib/errors.js';
import { untrustedRootsFor } from '../lib/project-roots.js';
import { withSnippets } from './snippets.js';
import {
  type Finding,
  type ScanContext,
  type Scanner,
  type ScannerRun,
  type ScanReport,
  SEVERITIES,
  type Severity,
  type SeveritySummary,
  severityRank,
} from './types.js';

export interface ScanOptions {
  readonly target: string;
  readonly scanners: readonly Scanner[];
  readonly timeoutMs: number;
  readonly strict?: boolean;
  readonly toolVersion: string;
  readonly onProgress?: (message: string) => void;
}

interface ScannerOutcome {
  readonly run: ScannerRun;
  readonly findings: readonly Finding[];
}

export async function runScan(options: ScanOptions): Promise<ScanReport> {
  const target = path.resolve(options.target);
  const info = await stat(target).catch(() => null);
  if (!info?.isDirectory()) throw new Error(`o alvo não é um diretório: ${target}`);

  const context: ScanContext = {
    target,
    untrustedRoots: await untrustedRootsFor(target),
    timeoutMs: options.timeoutMs,
    strict: options.strict ?? false,
  };
  const outcomes = await Promise.all(
    options.scanners.map((scanner) => runScanner(scanner, context, options)),
  );
  const findings = await withSnippets(target, sortFindings(dedupe(outcomes.flatMap((o) => o.findings))));

  return {
    schemaVersion: 1,
    tool: { name: 'winnow', version: options.toolVersion },
    target,
    generatedAt: new Date().toISOString(),
    scanners: outcomes.map((o) => o.run),
    summary: summarize(findings),
    findings,
  };
}

/** Roda um scanner isolado: falha ou ausência dele nunca derruba os outros. */
async function runScanner(
  scanner: Scanner,
  context: ScanContext,
  options: ScanOptions,
): Promise<ScannerOutcome> {
  const startedAt = Date.now();
  const elapsedMs = () => Date.now() - startedAt;
  const base = { scanner: scanner.name };

  try {
    const version = await scanner.version({ untrustedRoots: context.untrustedRoots });
    if (version === null) {
      const detail = `não instalado — ${scanner.installHint}`;
      return { run: { ...base, status: 'skipped', detail, durationMs: elapsedMs() }, findings: [] };
    }

    options.onProgress?.(`rodando ${scanner.name} ${version}…`);
    const { findings, warnings, incomplete } = await scanner.scan(context);
    options.onProgress?.(`${scanner.name}: ${findings.length} achado(s) em ${formatSeconds(elapsedMs())}`);

    return {
      run: {
        ...base,
        status: 'ok',
        version,
        findings: findings.length,
        warnings,
        incomplete,
        durationMs: elapsedMs(),
      },
      findings,
    };
  } catch (error) {
    return {
      run: { ...base, status: 'failed', detail: errorMessage(error), durationMs: elapsedMs() },
      findings: [],
    };
  }
}

/** Mesmo id = mesmo problema no mesmo lugar; fica a primeira ocorrência. */
function dedupe(findings: readonly Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const finding of findings) {
    if (!byId.has(finding.id)) byId.set(finding.id, finding);
  }
  return [...byId.values()];
}

export function formatSeconds(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

/** Mais grave primeiro; depois por arquivo e linha, para uma saída estável. */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      a.location.file.localeCompare(b.location.file) ||
      (a.location.startLine ?? 0) - (b.location.startLine ?? 0) ||
      a.ruleId.localeCompare(b.ruleId),
  );
}

export function summarize(findings: readonly Finding[]): SeveritySummary {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const finding of findings) counts[finding.severity] += 1;
  return { ...counts, total: findings.length };
}

/** true se algum achado tiver gravidade >= limite (usado pelo --fail-on no CI). */
export function exceedsThreshold(findings: readonly Finding[], threshold: Severity): boolean {
  return findings.some((f) => severityRank(f.severity) >= severityRank(threshold));
}
