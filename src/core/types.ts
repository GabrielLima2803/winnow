/**
 * Formato único de achado. Todo scanner (Semgrep, OSV-Scanner, …) é
 * normalizado para isto: é o contrato que a triagem com IA vai consumir.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Quanto maior, mais grave (critical = 5, info = 1). */
export function severityRank(severity: Severity): number {
  return SEVERITIES.length - SEVERITIES.indexOf(severity);
}

export type FindingKind = 'code' | 'dependency';

export interface Location {
  /** Caminho relativo à raiz do alvo, sempre com "/". */
  readonly file: string;
  readonly startLine?: number;
  readonly endLine?: number;
  readonly snippet?: string;
}

export interface PackageInfo {
  readonly name: string;
  readonly version: string;
  readonly ecosystem: string;
  readonly fixedVersions: readonly string[];
  /** Menor versão corrigida acima da atual, preferindo a mesma major. */
  readonly recommendedFix?: string;
}

export interface Finding {
  /** Hash estável: o mesmo problema no mesmo lugar gera o mesmo id entre execuções. */
  readonly id: string;
  readonly tool: string;
  readonly kind: FindingKind;
  readonly ruleId: string;
  readonly title: string;
  readonly message: string;
  readonly severity: Severity;
  /** Confiança declarada pela regra (quando o scanner informa). */
  readonly confidence?: string;
  readonly location: Location;
  readonly cwe: readonly string[];
  readonly references: readonly string[];
  readonly package?: PackageInfo;
  readonly aliases?: readonly string[];
}

export interface ScannerOutput {
  readonly findings: readonly Finding[];
  /** Avisos que não afetam o resultado (ex.: nenhum lockfile encontrado). */
  readonly warnings: readonly string[];
  /**
   * Motivos pelos quais a análise pode ter deixado algo de fora (resultados
   * descartados, erros de análise). Com --fail-on, qualquer item reprova o build.
   */
  readonly incomplete: readonly string[];
}

export interface VersionContext {
  /** Diretórios onde o binário NÃO pode estar (o projeto analisado). */
  readonly untrustedRoots: readonly string[];
}

export interface ScanContext {
  /** Caminho absoluto do diretório analisado. */
  readonly target: string;
  /** Diretórios controlados pelo projeto: nenhum binário é buscado neles. */
  readonly untrustedRoots: readonly string[];
  readonly timeoutMs: number;
  /** Arquivos que o scanner não conseguiu ler também tornam a análise incompleta. */
  readonly strict: boolean;
}

export interface Scanner {
  readonly name: string;
  readonly installHint: string;
  /** Versão instalada, ou null se o scanner não estiver disponível. */
  version(context: VersionContext): Promise<string | null>;
  scan(context: ScanContext): Promise<ScannerOutput>;
}

interface ScannerRunBase {
  readonly scanner: string;
  readonly durationMs: number;
}

/** Resultado de um scanner: união discriminada por `status`. */
export type ScannerRun =
  | (ScannerRunBase & {
      readonly status: 'ok';
      readonly version: string;
      readonly findings: number;
      readonly warnings: readonly string[];
      readonly incomplete: readonly string[];
    })
  | (ScannerRunBase & { readonly status: 'skipped' | 'failed'; readonly detail: string });

export type SeveritySummary = Readonly<Record<Severity, number>> & { readonly total: number };

export interface ScanReport {
  readonly schemaVersion: 1;
  readonly tool: { readonly name: 'winnow'; readonly version: string };
  readonly target: string;
  readonly generatedAt: string;
  readonly scanners: readonly ScannerRun[];
  readonly summary: SeveritySummary;
  readonly findings: readonly Finding[];
}
