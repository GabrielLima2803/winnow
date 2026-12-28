import { z } from 'zod';
import type { Finding, Scanner, ScannerOutput, Severity } from '../core/types.js';
import { commandVersion, type ExecResult, parseJsonOutput, run, stderrTail } from '../lib/exec.js';
import { stableId } from '../lib/hash.js';
import { toRelative } from '../lib/paths.js';
import { asArray, normalizeCwe } from '../lib/text.js';

const TOOL = 'semgrep';

const stringOrList = z.union([z.string(), z.array(z.string())]).optional();

const resultSchema = z.object({
  check_id: z.string(),
  path: z.string(),
  start: z.object({ line: z.number() }),
  end: z.object({ line: z.number() }),
  extra: z.object({
    message: z.string().default(''),
    severity: z.string().default('WARNING'),
    metadata: z
      .object({
        cwe: stringOrList,
        references: stringOrList,
        confidence: z.string().optional(),
      })
      .optional(),
  }),
});

const outputSchema = z.object({
  results: z.array(z.unknown()).default([]),
  errors: z.array(z.object({ level: z.string().optional(), type: z.unknown().optional() })).default([]),
});

type SemgrepResult = z.infer<typeof resultSchema>;

const SEVERITY_BY_LABEL: Readonly<Record<string, Severity>> = {
  CRITICAL: 'critical',
  ERROR: 'high',
  HIGH: 'high',
  WARNING: 'medium',
  MEDIUM: 'medium',
  INFO: 'low',
  LOW: 'low',
  INVENTORY: 'info',
  EXPERIMENT: 'info',
};

/** "javascript.express.security.foo-bar.foo-bar" -> "foo bar" */
function titleFromRule(checkId: string): string {
  const lastSegment = checkId.split('.').pop() ?? checkId;
  return lastSegment.replace(/[-_]+/g, ' ');
}

function toFinding(result: SemgrepResult, target: string): Finding {
  const file = toRelative(target, result.path);
  const metadata = result.extra.metadata ?? {};

  return {
    id: stableId(TOOL, result.check_id, file, result.start.line),
    tool: TOOL,
    kind: 'code',
    ruleId: result.check_id,
    title: titleFromRule(result.check_id),
    message: result.extra.message.trim(),
    severity: SEVERITY_BY_LABEL[result.extra.severity.toUpperCase()] ?? 'medium',
    confidence: metadata.confidence?.toLowerCase(),
    location: { file, startLine: result.start.line, endLine: result.end.line },
    cwe: normalizeCwe(asArray(metadata.cwe)),
    references: asArray(metadata.references),
  };
}

/**
 * Erros em que o problema é o ARQUIVO (sintaxe que o parser não entende):
 * comuns em código legado, viram aviso. Qualquer outro tipo (timeout, falta de
 * memória, matches truncados, desconhecido) significa que a análise não
 * terminou e marca o scanner como incompleto.
 */
const FILE_PARSE_ERROR =
  /^(syntax error|lexical error|other syntax error|ast builder error|partial parsing)$/i;

function errorType(type: unknown): string {
  // O tipo vem como string ("Syntax error") ou como lista (["PartialParsing", …]).
  if (typeof type === 'string') return type;
  if (Array.isArray(type) && typeof type[0] === 'string') return type[0];
  return 'desconhecido';
}

export function parseSemgrepOutput(
  json: unknown,
  target: string,
  options: { readonly strict?: boolean } = {},
): ScannerOutput {
  const output = outputSchema.parse(json);
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const incomplete: string[] = [];

  for (const raw of output.results) {
    const parsed = resultSchema.safeParse(raw);
    if (parsed.success) {
      findings.push(toFinding(parsed.data, target));
    } else {
      incomplete.push(
        `resultado do semgrep descartado (formato inesperado): ${parsed.error.issues[0]?.message}`,
      );
    }
  }

  const unreadable = output.errors.filter(
    (e) => e.level !== 'error' && FILE_PARSE_ERROR.test(errorType(e.type)),
  );
  const analysisErrors = output.errors.length - unreadable.length;
  if (analysisErrors > 0) {
    const types = [
      ...new Set(output.errors.filter((e) => !unreadable.includes(e)).map((e) => errorType(e.type))),
    ];
    incomplete.push(`semgrep teve ${analysisErrors} erro(s) de análise (${types.join(', ')})`);
  }
  if (unreadable.length > 0) {
    const message = `semgrep não conseguiu ler ${unreadable.length} arquivo(s) (erro de sintaxe)`;
    (options.strict ? incomplete : warnings).push(message);
  }

  return { findings, warnings, incomplete };
}

/** 0 = ok, 1 = achados com --error. Qualquer outro código é falha (ex.: 7 = configuração inválida). */
const SUCCESS_EXIT_CODES: ReadonlySet<number> = new Set([0, 1]);

const fatalErrorsSchema = z.object({
  errors: z.array(z.object({ level: z.string().optional(), message: z.string().optional() })).default([]),
});

/**
 * Mesmo quando falha (regra inválida, sem rede), o Semgrep imprime um JSON
 * válido com `results: []`. Sem checar o exit code, isso viraria um falso
 * "nenhum achado".
 */
export function assertSemgrepSucceeded(result: ExecResult): void {
  if (SUCCESS_EXIT_CODES.has(result.code)) return;

  let detail = stderrTail(result);
  try {
    const { errors } = fatalErrorsSchema.parse(JSON.parse(result.stdout));
    const messages = errors.filter((e) => e.level === 'error' && e.message).map((e) => e.message);
    if (messages.length > 0) detail = messages.join(' | ');
  } catch {
    // stdout não é JSON: fica a mensagem do stderr.
  }
  throw new Error(`${TOOL} falhou (exit ${result.code}): ${detail}`);
}

export function createSemgrepScanner(options: { readonly config: string }): Scanner {
  return {
    name: TOOL,
    installHint: 'pipx install semgrep   (ou: pip install --user semgrep / brew install semgrep)',

    version: ({ untrustedRoots }) =>
      commandVersion(TOOL, (stdout) => stdout.trim().split('\n').pop()?.trim(), untrustedRoots),

    async scan({ target, untrustedRoots, timeoutMs, strict }) {
      // --metrics=off: nada sobre o seu código é enviado à Semgrep.
      // As regras (p/default) são baixadas do registry; o código fica local.
      const args = ['scan', '--json', '--quiet', '--metrics=off', '--config', options.config, '.'];
      const result = await run(TOOL, args, { cwd: target, untrustedRoots, timeoutMs });
      assertSemgrepSucceeded(result);
      return parseSemgrepOutput(parseJsonOutput(TOOL, result), target, { strict });
    },
  };
}
