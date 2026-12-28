import { constants } from 'node:fs';
import { access, stat } from 'node:fs/promises';
import path from 'node:path';

export interface ResolveOptions {
  /** Diretórios em que NUNCA se procura o binário (ex.: o projeto analisado). */
  readonly untrustedRoots?: readonly string[];
  readonly pathEnv?: string;
  readonly platform?: NodeJS.Platform;
  readonly pathExt?: string;
}

function isSameOrInside(root: string, candidate: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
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

/** Entradas do PATH que podem ser usadas: só absolutas e fora dos diretórios não confiáveis. */
function trustedDirectories(options: ResolveOptions, platform: NodeJS.Platform): string[] {
  const untrustedRoots = options.untrustedRoots ?? [];
  return (options.pathEnv ?? process.env.PATH ?? '')
    .split(platform === 'win32' ? ';' : ':')
    .filter((dir) => path.isAbsolute(dir))
    .filter((dir) => !untrustedRoots.some((root) => isSameOrInside(root, dir)));
}

/**
 * Encontra o caminho absoluto de um binário procurando SÓ em entradas absolutas
 * do PATH e fora dos diretórios não confiáveis.
 *
 * Sem isso, um repositório malicioso com um `semgrep.exe` na raiz seria
 * executado ao ser analisado: no Windows, o diretório de trabalho entra na busca
 * por executáveis, e em qualquer sistema uma entrada relativa no PATH (como `.`)
 * aponta para dentro do projeto.
 *
 * Retorna null se não encontrar.
 */
export async function resolveExecutable(
  command: string,
  options: ResolveOptions = {},
): Promise<string | null> {
  if (path.isAbsolute(command)) return (await isExecutableFile(command)) ? command : null;

  const platform = options.platform ?? process.platform;
  const extensions = executableExtensions(options, platform);

  for (const directory of trustedDirectories(options, platform)) {
    for (const extension of extensions) {
      const candidate = path.join(directory, `${command}${extension}`);
      if (await isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}
