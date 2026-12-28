import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { isInside } from '../lib/paths.js';
import type { Finding } from './types.js';

const MAX_SNIPPET_LINES = 6;

/**
 * Devolve os achados com o trecho de código lido direto do disco (o Semgrep OSS
 * não devolve o trecho sem login). Caminhos fora do alvo são ignorados: a saída
 * de um scanner nunca deve conseguir ler arquivos fora do projeto.
 */
export async function withSnippets(target: string, findings: readonly Finding[]): Promise<Finding[]> {
  const files = new Map<string, Promise<string[] | null>>();

  const readLines = (absolute: string): Promise<string[] | null> => {
    let lines = files.get(absolute);
    if (!lines) {
      lines = readFile(absolute, 'utf8').then(
        (text) => text.split(/\r?\n/),
        () => null,
      );
      files.set(absolute, lines);
    }
    return lines;
  };

  return Promise.all(
    findings.map(async (finding) => {
      const { file, startLine, endLine } = finding.location;
      if (finding.kind !== 'code' || !startLine) return finding;

      const absolute = path.resolve(target, file);
      if (!isInside(target, absolute)) return finding;

      const lines = await readLines(absolute);
      if (!lines) return finding;

      const lastLine = Math.min(endLine ?? startLine, startLine + MAX_SNIPPET_LINES - 1);
      const snippet = lines.slice(startLine - 1, lastLine).join('\n');
      return { ...finding, location: { ...finding.location, snippet } };
    }),
  );
}
