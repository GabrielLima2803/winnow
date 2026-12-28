import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { compareVersions, recommendFix } from '../src/lib/versions.js';
import { parseOsvOutput, severityFromCvss } from '../src/scanners/osv.js';
import { parseSemgrepOutput } from '../src/scanners/semgrep.js';

// Fixtures capturadas de execuções reais (semgrep 1.190 / osv-scanner 2.8.1)
// contra examples/vulnerable-app, com o caminho local trocado por /project.
const fixture = (name: string): unknown =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));

describe('parseSemgrepOutput', () => {
  const { findings, warnings } = parseSemgrepOutput(fixture('semgrep.json'), '/project');

  it('normaliza todos os resultados', () => {
    expect(warnings).toEqual([]);
    expect(findings).toHaveLength(4);
    expect(findings.every((f) => f.tool === 'semgrep' && f.kind === 'code')).toBe(true);
  });

  it('mapeia gravidade, CWE, local e confiança', () => {
    const cmd = findings.find((f) => f.ruleId.endsWith('detect-child-process'))!;
    expect(cmd).toMatchObject({
      severity: 'high',
      cwe: ['CWE-78'],
      confidence: 'low',
      title: 'detect child process',
      location: { file: 'server.js', startLine: 25 },
    });
    expect(findings.find((f) => f.ruleId.endsWith('express-open-redirect'))?.severity).toBe('medium');
    expect(findings.find((f) => f.ruleId.endsWith('csurf-middleware-usage'))?.severity).toBe('low');
  });

  it('gera ids estáveis e únicos', () => {
    const again = parseSemgrepOutput(fixture('semgrep.json'), '/project').findings;
    expect(again.map((f) => f.id)).toEqual(findings.map((f) => f.id));
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
  });

  it('resultado malformado não derruba a análise, mas a marca como incompleta', () => {
    const out = parseSemgrepOutput({ results: [{ check_id: 'x' }], errors: [] }, '/project');
    expect(out.findings).toEqual([]);
    expect(out.incomplete[0]).toContain('formato inesperado');
  });
});

describe('parseOsvOutput', () => {
  const { findings, warnings } = parseOsvOutput(fixture('osv.json'), '/project');
  const byPkg = (name: string) => findings.filter((f) => f.package?.name === name);

  it('gera um achado por grupo (aliases do mesmo problema não duplicam)', () => {
    expect(warnings).toEqual([]);
    // path-to-regexp tem 3 vulnerabilidades, mas 2 delas estão no mesmo grupo
    expect(byPkg('path-to-regexp')).toHaveLength(2);
    const grouped = byPkg('path-to-regexp').find((f) => f.aliases?.includes('GHSA-9wv6-86v2-598j'))!;
    expect(grouped.ruleId).toBe('GHSA-37ch-88jc-xwx2');
  });

  it('usa a nota CVSS do grupo e cai para o rótulo do advisory quando não há nota', () => {
    const minimist = byPkg('minimist')[0]!;
    expect(minimist.severity).toBe('critical'); // 9.8
    expect(minimist.cwe).toEqual(['CWE-1321']);
    expect(minimist.location.file).toBe('package-lock.json');

    const cookie = byPkg('cookie')[0]!; // max_severity "" -> database_specific.severity = LOW
    expect(cookie.severity).toBe('low');
    expect(cookie.aliases).toContain('CVE-2024-47764');
  });

  it('recomenda o upgrade menos arriscado', () => {
    expect(byPkg('minimist')[0]?.package).toMatchObject({ version: '1.2.5', recommendedFix: '1.2.6' });
    expect(byPkg('jsonwebtoken')[0]?.package?.recommendedFix).toBe('9.0.0');
  });

  it('aceita results nulo (nenhuma vulnerabilidade)', () => {
    expect(parseOsvOutput({ results: null }, '/project').findings).toEqual([]);
  });
});

describe('versões', () => {
  it('compara numericamente', () => {
    expect(compareVersions('0.1.10', '0.1.9')).toBeGreaterThan(0);
    expect(compareVersions('v1.2.0', '1.2')).toBe(0);
  });

  it('prefere a correção na mesma major', () => {
    expect(recommendFix('0.1.7', ['8.0.0', '0.1.12', '1.9.0', '0.1.10'])).toBe('0.1.10');
    expect(recommendFix('2.0.0', ['3.1.0', '3.0.1'])).toBe('3.0.1');
    expect(recommendFix('5.0.0', ['1.0.0'])).toBeUndefined();
  });
});

describe('severityFromCvss', () => {
  it.each([
    [9.8, 'critical'],
    [7.0, 'high'],
    [4.0, 'medium'],
    [0.1, 'low'],
    [0, 'info'],
  ] as const)('%s -> %s', (score, expected) => {
    expect(severityFromCvss(score)).toBe(expected);
  });
});
