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

/** true se `dir` for a pasta pessoal ou uma ancestral dela (onde ficam os binários da pessoa). */
function containsHome(dir: string, home: string): boolean {
  return isSameOrInside(dir, home);
}

/**
 * Diretórios que o projeto analisado controla e onde, portanto, nenhum binário
 * pode ser buscado:
 *
 * - o próprio alvo, SEMPRE (mesmo que seja a pasta pessoal: analisar `~` sem
 *   achar o Semgrep em `~/.local/bin` é uma falha visível, não uma brecha);
 * - a raiz do repositório git que o contém (analisar `repo/sub` não pode confiar
 *   em `repo/node_modules/.bin`), exceto se essa raiz contiver a pasta pessoal,
 *   como num repositório de dotfiles em `~`.
 */
export async function untrustedRootsFor(target: string, home: string = homedir()): Promise<string[]> {
  const explicit = path.resolve(target);
  const gitRoot = await enclosingGitRoot(explicit);
  const roots = gitRoot && !containsHome(gitRoot, home) ? [explicit, gitRoot] : [explicit];
  return [...new Set(roots)];
}

/**
 * Para o `doctor`, que não analisa nada: o diretório atual só é suspeito se
 * for um projeto. Rodar da pasta pessoal precisa continuar achando `~/.local/bin`.
 */
export async function untrustedRootsForWorkingDirectory(
  cwd: string,
  home: string = homedir(),
): Promise<string[]> {
  const roots = [path.resolve(cwd), await enclosingGitRoot(cwd)].filter(
    (root): root is string => root !== undefined && !containsHome(root, home),
  );
  return [...new Set(roots)];
}
