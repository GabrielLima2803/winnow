import pc from 'picocolors';
import { formatSeconds } from '../core/scan.js';
import { type Finding, type ScannerRun, type ScanReport, SEVERITIES, type Severity } from '../core/types.js';
import { truncate } from '../lib/text.js';

const BADGE: Readonly<Record<Severity, (text: string) => string>> = {
  critical: (text) => pc.bgRed(pc.white(pc.bold(text))),
  high: (text) => pc.red(pc.bold(text)),
  medium: (text) => pc.yellow(text),
  low: (text) => pc.cyan(text),
  info: (text) => pc.dim(text),
};

const LABEL: Readonly<Record<Severity, string>> = {
  critical: 'CRÍTICO',
  high: 'ALTO',
  medium: 'MÉDIO',
  low: 'BAIXO',
  info: 'INFO',
};

const SNIPPET_PREVIEW_LINES = 3;

export interface TerminalOptions {
  /** Máximo de achados exibidos. */
  readonly limit: number;
  /** Como mostrar o alvo no cabeçalho (ex.: o caminho que a pessoa digitou). */
  readonly targetLabel?: string;
}

export function renderTerminal(report: ScanReport, { limit, targetLabel }: TerminalOptions): string {
  const hidden = report.findings.length - limit;
  const lines = [
    '',
    `${pc.bold(`winnow ${report.tool.version}`)}${pc.dim(` — ${targetLabel ?? report.target}`)}`,
    '',
    ...report.scanners.flatMap(renderScannerRun),
    '',
    renderSummary(report),
    '',
    ...report.findings.slice(0, limit).flatMap(renderFinding),
  ];

  if (hidden > 0) {
    lines.push(
      pc.dim(`  … e mais ${hidden} achado(s). Use --limit ou --output relatorio.json para ver todos.`),
      '',
    );
  }
  return lines.join('\n');
}

function renderScannerRun(run: ScannerRun): string[] {
  const name = run.scanner.padEnd(12);
  switch (run.status) {
    case 'ok': {
      const meta = `${run.version} · ${run.findings} achado(s) · ${formatSeconds(run.durationMs)}`;
      return [
        `  ${pc.green('✔')} ${name} ${pc.dim(meta)}`,
        ...run.warnings.map((warning) => `      ${pc.yellow('!')} ${pc.dim(warning)}`),
      ];
    }
    case 'skipped':
      return [`  ${pc.yellow('–')} ${name} ${pc.dim(run.detail)}`];
    case 'failed':
      return [`  ${pc.red('✖')} ${name} ${pc.dim(run.detail)}`];
  }
}

function renderSummary({ summary }: ScanReport): string {
  const counts = SEVERITIES.filter((s) => summary[s] > 0).map((s) => BADGE[s](`${summary[s]} ${LABEL[s]}`));
  const breakdown = counts.length > 0 ? `  ${counts.join(pc.dim(' · '))}` : '';
  return `  ${pc.bold(`${summary.total} achado(s)`)}${breakdown}`;
}

function renderFinding(finding: Finding): string[] {
  const { location } = finding;
  const where = location.startLine ? `${location.file}:${location.startLine}` : location.file;
  const tags = [finding.tool, finding.ruleId, ...finding.cwe].join(' · ');

  return [
    `  ${BADGE[finding.severity](`[${LABEL[finding.severity]}]`)} ${pc.bold(truncate(finding.title, 100))}`,
    `    ${pc.underline(where)}  ${pc.dim(truncate(tags, 110))}`,
    ...renderMessage(finding),
    ...renderSnippet(finding),
    ...renderFix(finding),
    '',
  ];
}

function renderMessage(finding: Finding): string[] {
  if (finding.kind !== 'code' || !finding.message) return [];
  const firstLine = finding.message.split('\n')[0] ?? '';
  return [`    ${truncate(firstLine, 160)}`];
}

function renderSnippet({ location }: Finding): string[] {
  if (!location.snippet) return [];
  return location.snippet
    .split('\n')
    .slice(0, SNIPPET_PREVIEW_LINES)
    .map((line, index) => {
      const lineNumber = String((location.startLine ?? 0) + index).padStart(5);
      return `${pc.dim(`    ${lineNumber} │ `)}${truncate(line, 120)}`;
    });
}

function renderFix({ package: pkg }: Finding): string[] {
  if (!pkg) return [];
  const fix = pkg.recommendedFix
    ? pc.green(`atualize para ${pkg.recommendedFix}`)
    : pc.yellow('sem versão corrigida publicada');
  return [`    ${pc.dim(pkg.ecosystem)} → ${fix}`];
}
