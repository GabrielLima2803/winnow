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

// C0 (exceto tab), DEL, C1 e os controles bidirecionais do Unicode usados no
// ataque "Trojan Source" (CVE-2021-42574).
const UNSAFE_FOR_TERMINAL =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: casar caracteres de controle é exatamente o objetivo.
  /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Torna visível qualquer caractere de controle em texto vindo de fora (código
 * analisado, saída de scanner). Sem isso, um arquivo malicioso poderia mandar
 * sequências ANSI que apagam a tela, escondem achados ou alteram o terminal.
 * Ex.: ESC vira o texto literal "\u001b".
 */
export function toTerminalSafe(text: string): string {
  return text.replace(
    UNSAFE_FOR_TERMINAL,
    (char) => `\\u${(char.codePointAt(0) ?? 0).toString(16).padStart(4, '0')}`,
  );
}
