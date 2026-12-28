import { type ExecFileException, execFile } from 'node:child_process';
import { childEnvironment, resolveExecutable, trustedSearchPath } from './executable.js';

const MAX_OUTPUT_BYTES = 512 * 1024 * 1024;

export interface ExecResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface ExecOptions {
  /**
   * Diretórios não confiáveis (o projeto analisado). Obrigatório de propósito:
   * esquecer de passar seria uma brecha silenciosa. O `cwd` é sempre incluído.
   */
  readonly untrustedRoots: readonly string[];
  readonly cwd?: string;
  readonly timeoutMs?: number;
}

export class CommandNotFoundError extends Error {
  constructor(readonly command: string) {
    super(`comando não encontrado: ${command}`);
    this.name = 'CommandNotFoundError';
  }
}

export class CommandTimeoutError extends Error {
  constructor(command: string, timeoutMs: number) {
    super(`${command} excedeu o tempo limite de ${timeoutMs} ms`);
    this.name = 'CommandTimeoutError';
  }
}

/**
 * Executa um binário SEM shell (execFile): argumentos nunca viram comandos.
 *
 * O binário é resolvido para um caminho absoluto fora dos diretórios não
 * confiáveis, e o processo filho recebe um PATH sem eles. Exit code diferente de zero não é erro, porque
 * vários scanners usam o código de saída para dizer "encontrei problemas". Só
 * rejeita quando o processo não pôde rodar (binário ausente, timeout, saída
 * grande demais).
 */
export async function run(
  command: string,
  args: readonly string[],
  options: ExecOptions,
): Promise<ExecResult> {
  const timeoutMs = options.timeoutMs ?? 0;
  const untrustedRoots = options.cwd ? [...options.untrustedRoots, options.cwd] : options.untrustedRoots;
  const searchPath = await trustedSearchPath({ untrustedRoots });
  const executable = await resolveExecutable(command, { untrustedRoots });
  if (!executable) throw new CommandNotFoundError(command);

  return new Promise((resolve, reject) => {
    execFile(
      executable,
      args,
      {
        cwd: options.cwd,
        env: childEnvironment(searchPath),
        timeout: timeoutMs,
        maxBuffer: MAX_OUTPUT_BYTES,
        encoding: 'utf8',
        windowsHide: true,
      },
      (error: ExecFileException | null, stdout, stderr) => {
        if (!error) {
          resolve({ code: 0, stdout, stderr });
        } else if (typeof error.code === 'number' && !error.killed) {
          resolve({ code: error.code, stdout, stderr });
        } else {
          reject(toLaunchError(command, timeoutMs, error));
        }
      },
    );
  });
}

/** Traduz a falha de execução (o processo nem chegou a terminar) num erro claro. */
function toLaunchError(command: string, timeoutMs: number, error: ExecFileException): Error {
  if (error.code === 'ENOENT') return new CommandNotFoundError(command);
  if (error.killed) return new CommandTimeoutError(command, timeoutMs);
  return new Error(`falha ao executar ${command}: ${error.message}`, { cause: error });
}

/** Versão do comando, ou null se ele não estiver instalado (fora dos diretórios não confiáveis). */
export async function commandVersion(
  command: string,
  extract: (stdout: string) => string | undefined,
  untrustedRoots: readonly string[],
): Promise<string | null> {
  try {
    const result = await run(command, ['--version'], { untrustedRoots, timeoutMs: 60_000 });
    return result.code === 0 ? (extract(result.stdout) ?? null) : null;
  } catch (error) {
    if (error instanceof CommandNotFoundError) return null;
    throw error;
  }
}

/** Interpreta o stdout como JSON; se falhar, gera um erro com o fim do stderr. */
export function parseJsonOutput(tool: string, result: ExecResult): unknown {
  try {
    return JSON.parse(result.stdout);
  } catch {
    throw new Error(`${tool} falhou (exit ${result.code}): ${stderrTail(result)}`);
  }
}

/** Últimas linhas do stderr, para mensagens de erro legíveis. */
export function stderrTail(result: ExecResult, lines = 5): string {
  return result.stderr.trim().split('\n').slice(-lines).join('\n') || 'saída vazia';
}
