import type { Scanner } from '../core/types.js';
import { createOsvScanner } from './osv.js';
import { createSemgrepScanner } from './semgrep.js';

export interface ScannerOptions {
  readonly semgrepConfig: string;
}

/** Registro de scanners: para adicionar um novo, crie o adaptador e registre aqui. */
const REGISTRY = {
  semgrep: (options: ScannerOptions) => createSemgrepScanner({ config: options.semgrepConfig }),
  'osv-scanner': () => createOsvScanner(),
} as const satisfies Record<string, (options: ScannerOptions) => Scanner>;

export type ScannerName = keyof typeof REGISTRY;

export const SCANNER_NAMES = Object.keys(REGISTRY) as ScannerName[];

export function isScannerName(name: string): name is ScannerName {
  return Object.hasOwn(REGISTRY, name);
}

export function buildScanners(names: readonly ScannerName[], options: ScannerOptions): Scanner[] {
  return names.map((name) => REGISTRY[name](options));
}
