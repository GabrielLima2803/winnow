import path from 'node:path';

/** Converte um caminho reportado pelo scanner em relativo ao alvo, com "/". */
export function toRelative(target: string, reported: string): string {
  const absolute = path.resolve(target, reported);
  return path.relative(target, absolute).split(path.sep).join('/');
}

/** true se `candidate` (absoluto) estiver dentro de `root`. Defesa contra path traversal. */
export function isInside(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
}
