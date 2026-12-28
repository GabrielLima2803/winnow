import path from 'node:path';

/** Converte um caminho reportado pelo scanner em relativo ao alvo, com "/". */
export function toRelative(target: string, reported: string): string {
  const absolute = path.resolve(target, reported);
  return path.relative(target, absolute).split(path.sep).join('/');
}

/**
 * true se `candidate` for o próprio `root` ou estiver dentro dele.
 * Compara segmentos, não prefixos: uma pasta chamada "..algo" dentro do root
 * continua dentro (um `startsWith('..')` erraria esse caso).
 */
export function isSameOrInside(root: string, candidate: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  if (relative === '') return true;
  if (path.isAbsolute(relative)) return false;
  return relative !== '..' && !relative.startsWith(`..${path.sep}`);
}

/** true se `candidate` estiver estritamente dentro de `root`. Defesa contra path traversal. */
export function isInside(root: string, candidate: string): boolean {
  return isSameOrInside(root, candidate) && path.resolve(root) !== path.resolve(candidate);
}
