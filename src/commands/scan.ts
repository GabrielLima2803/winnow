import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import pc from 'picocolors';
import { z } from 'zod';
import { exceedsThreshold, runScan } from '../core/scan.js';
import { type ScannerRun, type ScanReport, SEVERITIES, type Severity } from '../core/types.js';
import { toTerminalSafe } from '../lib/text.js';
import { renderTerminal } from '../report/terminal.js';
import { buildScanners, isScannerName, SCANNER_NAMES } from '../scanners/index.js';

export const EXIT_CODE = { ok: 0, thresholdExceeded: 1, error: 2 } as const;

/**
 * Uma linha para o stderr, com o texto sanitizado. Mensagens carregam nomes de
 * arquivo e saídas de scanner, que vêm do projeto analisado; sem quebras de
 * linha cruas, ninguém consegue começar uma linha com `::` e injetar um
 * comando de workflow no log do GitHub Actions.
 */
export function stderrLine(message: string, color: (text: string) => string = (text) => text): string {
  return `${color(toTerminalSafe(message))}\n`;
}

export const DEFAULT_SCANNERS = SCANNER_NAMES.join(',');

/**
 * Opções do `scan` validadas na borda: o Commander entrega `any`, então tudo
 * passa por aqui antes de chegar ao resto do código.
 */
const scanOptionsSchema = z.object({
  format: z.enum(['terminal', 'json']),
  output: z.string().min(1).optional(),
  scanners: z
    .string()
    .transform((list) =>
      list
        .split(',')
        .map((name) => name.trim())
        .filter(Boolean),
    )
    .pipe(
      z
        .array(
          z.string().refine(isScannerName, {
            error: (issue) =>
              `scanner desconhecido: "${String(issue.input)}" (disponíveis: ${DEFAULT_SCANNERS})`,
          }),
        )
        .min(1, 'informe ao menos um scanner'),
    ),
  semgrepConfig: z.string().min(1),
  failOn: z.enum(SEVERITIES).optional(),
  strict: z.boolean().default(false),
  limit: z.number().int().positive(),
  timeout: z.number().int().positive(),
});

export type ScanCommandOptions = z.input<typeof scanOptionsSchema>;

export async function scanCommand(target: string, rawOptions: unknown, toolVersion: string): Promise<number> {
  const parsed = scanOptionsSchema.safeParse(rawOptions);
  if (!parsed.success) {
    throw new Error(parsed.error.issues.map((issue) => issue.message).join('; '));
  }
  const options = parsed.data;

  const report = await runScan({
    target,
    scanners: buildScanners(options.scanners.filter(isScannerName), { semgrepConfig: options.semgrepConfig }),
    timeoutMs: options.timeout * 60_000,
    strict: options.strict,
    toolVersion,
    onProgress: (message) => process.stderr.write(stderrLine(`› ${message}`, pc.dim)),
  });

  if (options.output) await saveReport(report, options.output);

  // No terminal, mostra o alvo como foi digitado: o caminho absoluto exporia a estrutura da máquina.
  const rendered =
    options.format === 'json'
      ? toJson(report)
      : renderTerminal(report, { limit: options.limit, targetLabel: target });
  process.stdout.write(`${rendered}\n`);

  const outcome = decideExit(report, options.failOn);
  if (outcome.message) process.stderr.write(stderrLine(outcome.message, pc.red));
  return outcome.code;
}

type CompletedRun = Extract<ScannerRun, { status: 'ok' }>;

export interface ExitDecision {
  readonly code: number;
  readonly message?: string;
}

/**
 * Decide o código de saída. Com --fail-on o Winnow é um portão de segurança no
 * CI, então ele falha FECHADO: um scanner que não rodou torna a análise
 * incompleta, e uma análise incompleta não pode aprovar o build.
 */
export function decideExit(report: ScanReport, failOn: Severity | undefined): ExitDecision {
  const notOk = report.scanners.filter((run) => run.status !== 'ok').map((run) => run.scanner);
  const partial = report.scanners.filter(
    (run): run is CompletedRun => run.status === 'ok' && run.incomplete.length > 0,
  );

  if (notOk.length === report.scanners.length) {
    return { code: EXIT_CODE.error, message: 'nenhum scanner rodou com sucesso — veja `winnow doctor`' };
  }
  if (!failOn) return { code: EXIT_CODE.ok };
  if (exceedsThreshold(report.findings, failOn)) return { code: EXIT_CODE.thresholdExceeded };
  if (notOk.length > 0) {
    return {
      code: EXIT_CODE.error,
      message: `análise incompleta: ${notOk.join(', ')} não rodou. Com --fail-on, isso falha o build.`,
    };
  }
  if (partial.length > 0) {
    const reasons = partial.map((run) => `${run.scanner}: ${run.incomplete.join('; ')}`).join(' | ');
    return {
      code: EXIT_CODE.error,
      message: `análise incompleta (${reasons}). Com --fail-on, isso falha o build.`,
    };
  }
  return { code: EXIT_CODE.ok };
}

async function saveReport(report: ScanReport, output: string): Promise<void> {
  const file = path.resolve(output);
  await writeFile(file, `${toJson(report)}\n`, 'utf8');
  process.stderr.write(stderrLine(`› relatório salvo em ${file}`, pc.dim));
}

function toJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}
