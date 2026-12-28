import { stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { isSameOrInside } from './paths.js';

async function exists(file: string): Promise<boolean> {
  try {
    await stat(file);
    return true;
  } catch {
    // Não existe.
    return false;
  }
}

/** Raiz do repositório git que contém `dir` (o ancestral mais próximo com `.git`), se houver. */
export async function enclosingGitRoot(dir: string): Promise<string | undefined> {
  let current = path.resolve(dir);
  for (;;) {
    if (await exists(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) return undefined;
    current = parent;
  }
}

/**
 * Diretórios que o projeto analisado controla e onde, portanto, nenhum binário
 * pode ser buscado: o próprio alvo e a raiz do repositório que o contém
 * (analisar `repo/sub` não pode confiar em `repo/node_modules/.bin`).
 *
 * A pasta pessoal e suas ancestrais NUNCA entram: é lá que ficam os binários
 * instalados pela pessoa (`~/.local/bin`, onde o pipx instala o Semgrep), e um
 * repositório de dotfiles em `~` não pode desligar a ferramenta.
 */
export async function untrustedRootsFor(target: string, home: string = homedir()): Promise<string[]> {
  const candidates = [path.resolve(target), await enclosingGitRoot(target)];
  const roots = candidates.filter((root): root is string => root !== undefined);
  return [...new Set(roots.filter((root) => !isSameOrInside(root, home)))];
}
