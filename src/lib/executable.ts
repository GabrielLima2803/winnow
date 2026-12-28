import { constants } from 'node:fs';
import { access, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { isSameOrInside } from './paths.js';

export interface SearchPathOptions {
  /** Diretórios em que NUNCA se procura nem se executa binário (ex.: o projeto analisado). */
  readonly untrustedRoots: readonly string[];
  readonly pathEnv?: string;
  readonly platform?: NodeJS.Platform;
}

export interface ResolveOptions extends SearchPathOptions {
  readonly pathExt?: string;
}

/** Caminho canônico (symlinks resolvidos), ou null se não existir. */
async function canonical(target: string): Promise<string | null> {
  try {
    return await realpath(target);
  } catch {
    // Não existe: não há o que canonicalizar.
    return null;
  }
}

async function canonicalRoots(roots: readonly string[]): Promise<string[]> {
  const resolved = await Promise.all(roots.map(async (root) => [path.resolve(root), await canonical(root)]));
  return [...new Set(resolved.flat().filter((root): root is string => root !== null))];
}

function insideAny(roots: readonly string[], candidate: string): boolean {
  return roots.some((root) => isSameOrInside(root, candidate));
}

function separatorFor(platform: NodeJS.Platform): string {
  return platform === 'win32' ? ';' : ':';
}

/**
 * Diretórios do PATH que podem ser usados: só entradas absolutas, que existem e
 * que não estão (nem via symlink) dentro de um diretório não confiável.
 *
 * Esse mesmo PATH filtrado vai para o ambiente dos processos filhos: o Semgrep
 * chama o `git` por conta própria, e um `.` no PATH faria ele achar um `git`
 * plantado no projeto.
 */
export async function trustedSearchPath(options: SearchPathOptions): Promise<string[]> {
  const platform = options.platform ?? process.platform;
  const roots = await canonicalRoots(options.untrustedRoots);
  const entries = (options.pathEnv ?? process.env.PATH ?? '')
    .split(separatorFor(platform))
    .filter((dir) => path.isAbsolute(dir) && !insideAny(roots, dir));

  const checked = await Promise.all(
    entries.map(async (dir) => {
      const real = await canonical(dir);
      return real && !insideAny(roots, real) ? dir : null;
    }),
  );
  return [...new Set(checked.filter((dir): dir is string => dir !== null))];
}

async function isExecutableFile(candidate: string): Promise<boolean> {
  try {
    const info = await stat(candidate);
    if (!info.isFile()) return false;
    await access(candidate, constants.X_OK);
    return true;
  } catch {
    // Não existe ou não é executável: segue procurando no próximo diretório.
    return false;
  }
}

function executableExtensions(options: ResolveOptions, platform: NodeJS.Platform): string[] {
  if (platform !== 'win32') return [''];
  return (options.pathExt ?? process.env.PATHEXT ?? '.EXE;.COM').split(';').filter(Boolean);
}

/**
 * Encontra o caminho absoluto de um binário procurando SÓ no PATH confiável
 * (veja `trustedSearchPath`). O arquivo encontrado também não pode ser um
 * symlink apontando para dentro de um diretório não confiável.
 *
 * Sem isso, um repositório malicioso com um `semgrep.exe` na raiz seria
 * executado ao ser analisado: no Windows, o diretório de trabalho entra na busca
 * por executáveis, e em qualquer sistema uma entrada do PATH (como `.` ou
 * `projeto/node_modules/.bin`, que o `npm run` adiciona) aponta para dentro do projeto.
 *
 * Só aceita nomes simples ("semgrep"), nunca caminhos. Retorna null se não encontrar.
 */
export async function resolveExecutable(command: string, options: ResolveOptions): Promise<string | null> {
  if (command.includes('/') || command.includes('\\')) return null;

  const platform = options.platform ?? process.platform;
  const roots = await canonicalRoots(options.untrustedRoots);
  const names = executableExtensions(options, platform).map((extension) => `${command}${extension}`);

  for (const directory of await trustedSearchPath(options)) {
    for (const name of names) {
      const candidate = path.join(directory, name);
      if (await isTrustedExecutable(candidate, roots)) return candidate;
    }
  }
  return null;
}

/** Executável que, com symlinks resolvidos, não fica dentro de um diretório não confiável. */
async function isTrustedExecutable(candidate: string, roots: readonly string[]): Promise<boolean> {
  if (!(await isExecutableFile(candidate))) return false;
  const real = await canonical(candidate);
  return real !== null && !insideAny(roots, real);
}

/**
 * Ambiente para processos filhos: o PATH é trocado pelo PATH confiável. No
 * Windows a chave pode vir como "Path", então qualquer variação é removida.
 */
export function childEnvironment(
  searchPath: readonly string[],
  platform: NodeJS.Platform = process.platform,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (key.toUpperCase() !== 'PATH') env[key] = value;
  }
  env.PATH = searchPath.join(separatorFor(platform));
  // Impede que processos filhos no Windows busquem executáveis no diretório atual.
  env.NoDefaultCurrentDirectoryInExePath = '1';
  return env;
}
