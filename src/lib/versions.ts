function parseVersion(version: string): number[] {
  const [core = ''] = version.replace(/^v/, '').split(/[-+]/);
  return core.split('.').map((part) => Number.parseInt(part, 10) || 0);
}

function majorOf(version: string): number | undefined {
  return parseVersion(version)[0];
}

/** Compara versões "1.2.10" vs "1.2.9" numericamente (pré-release é ignorado). */
export function compareVersions(a: string, b: string): number {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const diff = (left[i] ?? 0) - (right[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Escolhe o upgrade menos arriscado: a menor versão corrigida acima da atual,
 * preferindo a mesma major (evita breaking changes).
 */
export function recommendFix(current: string, fixed: readonly string[]): string | undefined {
  const candidates = fixed.filter((v) => compareVersions(v, current) > 0).sort(compareVersions);
  const currentMajor = majorOf(current);
  return candidates.find((v) => majorOf(v) === currentMajor) ?? candidates[0];
}
