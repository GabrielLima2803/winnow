import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { isInside, toRelative } from '../src/lib/paths.js';
import { asArray, normalizeCwe, truncate } from '../src/lib/text.js';

describe('paths', () => {
  it('detecta caminhos fora da raiz', () => {
    const root = path.resolve('/projeto');
    expect(isInside(root, path.join(root, 'src/app.js'))).toBe(true);
    expect(isInside(root, path.resolve(root, '../segredo.txt'))).toBe(false);
    expect(isInside(root, path.resolve('/projeto-irmao/app.js'))).toBe(false);
    expect(isInside(root, root)).toBe(false);
  });

  it('normaliza caminhos reportados para relativo com "/"', () => {
    expect(toRelative('/projeto', '/projeto/src/app.js')).toBe('src/app.js');
    expect(toRelative('/projeto', 'src/app.js')).toBe('src/app.js');
  });
});

describe('text', () => {
  it('extrai ids de CWE sem duplicar', () => {
    expect(normalizeCwe(['CWE-89: SQL Injection', 'cwe-89', 'sem cwe', 'CWE-79'])).toEqual([
      'CWE-89',
      'CWE-79',
    ]);
  });

  it('aceita string ou lista', () => {
    expect(asArray(undefined)).toEqual([]);
    expect(asArray('a')).toEqual(['a']);
    expect(asArray(['a', 'b'])).toEqual(['a', 'b']);
  });

  it('trunca com reticências', () => {
    expect(truncate('  curto  ', 10)).toBe('curto');
    expect(truncate('um texto longo demais', 10)).toBe('um texto…');
  });
});
