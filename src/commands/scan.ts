import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import pc from 'picocolors';
import { z } from 'zod';
import { exceedsThreshold, runScan } from '../core/scan.js';
import { type ScanReport, SEVERITIES } from '../core/types.js';
import { renderTerminal } from '../report/terminal.js';
import { buildScanners, isScannerName, SCANNER_NAMES } from '../scanners/index.js';

export const EXIT_CODE = { ok: 0, thresholdExceeded: 1, error: 2 } as const;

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
    toolVersion,
    onProgress: (message) => process.stderr.write(pc.dim(`› ${message}\n`)),
  });

  if (options.output) await saveReport(report, options.output);

  // No terminal, mostra o alvo como foi digitado: o caminho absoluto exporia a estrutura da máquina.
  const rendered =
    options.format === 'json'
      ? toJson(report)
      : renderTerminal(report, { limit: options.limit, targetLabel: target });
  process.stdout.write(`${rendered}\n`);

  if (report.scanners.every((run) => run.status !== 'ok')) {
    process.stderr.write(pc.red('nenhum scanner rodou com sucesso — veja `winnow doctor`\n'));
    return EXIT_CODE.error;
  }
  if (options.failOn && exceedsThreshold(report.findings, options.failOn)) {
    return EXIT_CODE.thresholdExceeded;
  }
  return EXIT_CODE.ok;
}

async function saveReport(report: ScanReport, output: string): Promise<void> {
  const file = path.resolve(output);
  await writeFile(file, `${toJson(report)}\n`, 'utf8');
  process.stderr.write(pc.dim(`› relatório salvo em ${file}\n`));
}

function toJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}
