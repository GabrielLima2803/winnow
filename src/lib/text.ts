export function truncate(text: string, max: number): string {
  const clean = text.trim();
  return clean.length <= max ? clean : `${clean.slice(0, max - 1).trimEnd()}…`;
}

/** Normaliza campos que alguns scanners mandam ora como string, ora como lista. */
export function asArray(value: string | readonly string[] | undefined): string[] {
  if (value === undefined) return [];
  return typeof value === 'string' ? [value] : [...value];
}

/** "CWE-89: Improper Neutralization…" -> "CWE-89", sem duplicatas. */
export function normalizeCwe(values: readonly string[]): string[] {
  const ids = values.flatMap((value) => {
    const match = /CWE-\d+/i.exec(value);
    return match ? [match[0].toUpperCase()] : [];
  });
  return [...new Set(ids)];
}
