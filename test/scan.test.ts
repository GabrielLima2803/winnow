import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { exceedsThreshold, runScan, summarize } from '../src/core/scan.js';
import type { Finding, Scanner } from '../src/core/types.js';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: overrides.id ?? Math.random().toString(36).slice(2),
    tool: 'fake',
    kind: 'code',
    ruleId: 'rule',
    title: 'título',
    message: 'mensagem',
    severity: 'medium',
    location: { file: 'app.js', startLine: 1, endLine: 1 },
    cwe: [],
    references: [],
    ...overrides,
  };
}

function fakeScanner(
  name: string,
  behaviour: { version?: string | null; findings?: Finding[]; error?: Error },
): Scanner {
  return {
    name,
    installHint: `instale ${name}`,
    version: () => Promise.resolve(behaviour.version === undefined ? '1.0.0' : behaviour.version),
    scan: () =>
      behaviour.error
        ? Promise.reject(behaviour.error)
        : Promise.resolve({ findings: behaviour.findings ?? [], warnings: [], incomplete: [] }),
  };
}

async function tempProject(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'winnow-test-'));
  for (const [name, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, name)), { recursive: true });
    await writeFile(path.join(dir, name), content);
  }
  return dir;
}

describe('runScan', () => {
  it('marca scanner ausente como skipped e scanner com erro como failed, sem derrubar os outros', async () => {
    const target = await tempProject({ 'app.js': 'x' });
    const report = await runScan({
      target,
      toolVersion: 'test',
      timeoutMs: 1000,
      scanners: [
        fakeScanner('ausente', { version: null }),
        fakeScanner('quebrado', { error: new Error('boom') }),
        fakeScanner('ok', { findings: [finding()] }),
      ],
    });

    expect(report.scanners.map((s) => [s.scanner, s.status])).toEqual([
      ['ausente', 'skipped'],
      ['quebrado', 'failed'],
      ['ok', 'ok'],
    ]);
    const [skipped, failed] = report.scanners;
    expect(skipped?.status === 'skipped' ? skipped.detail : '').toContain('instale ausente');
    expect(failed?.status === 'failed' ? failed.detail : '').toBe('boom');
    expect(report.findings).toHaveLength(1);
  });

  it('deduplica por id e ordena do mais grave para o menos grave', async () => {
    const target = await tempProject({ 'a.js': 'x', 'b.js': 'y' });
    const report = await runScan({
      target,
      toolVersion: 'test',
      timeoutMs: 1000,
      scanners: [
        fakeScanner('s1', {
          findings: [
            finding({ id: 'low', severity: 'low' }),
            finding({ id: 'dup', severity: 'critical', location: { file: 'b.js', startLine: 1 } }),
          ],
        }),
        fakeScanner('s2', {
          findings: [
            finding({ id: 'dup', severity: 'critical', location: { file: 'b.js', startLine: 1 } }),
            finding({ id: 'high', severity: 'high' }),
          ],
        }),
      ],
    });

    expect(report.findings.map((f) => f.id)).toEqual(['dup', 'high', 'low']);
    expect(report.summary).toMatchObject({ total: 3, critical: 1, high: 1, low: 1, medium: 0 });
  });

  it('anexa o trecho de código lido do disco', async () => {
    const target = await tempProject({ 'src/app.js': 'linha1\nlinha2\nlinha3\nlinha4' });
    const report = await runScan({
      target,
      toolVersion: 'test',
      timeoutMs: 1000,
      scanners: [
        fakeScanner('s', {
          findings: [finding({ location: { file: 'src/app.js', startLine: 2, endLine: 3 } })],
        }),
      ],
    });
    expect(report.findings[0]?.location.snippet).toBe('linha2\nlinha3');
  });

  it('não lê arquivos fora do alvo (path traversal vindo da saída de um scanner)', async () => {
    const outside = await tempProject({ 'segredo.txt': 'NAO-DEVE-APARECER' });
    const target = await tempProject({ 'app.js': 'x' });
    const relative = path.relative(target, path.join(outside, 'segredo.txt'));

    const report = await runScan({
      target,
      toolVersion: 'test',
      timeoutMs: 1000,
      scanners: [fakeScanner('s', { findings: [finding({ location: { file: relative, startLine: 1 } })] })],
    });
    expect(report.findings[0]?.location.snippet).toBeUndefined();
  });

  it('rejeita alvo que não é diretório', async () => {
    await expect(
      runScan({ target: '/caminho/que/nao/existe', toolVersion: 't', timeoutMs: 1, scanners: [] }),
    ).rejects.toThrow('não é um diretório');
  });
});

describe('exceedsThreshold / summarize', () => {
  const findings = [finding({ severity: 'medium' }), finding({ severity: 'low' })];

  it('compara gravidade com o limite do --fail-on', () => {
    expect(exceedsThreshold(findings, 'medium')).toBe(true);
    expect(exceedsThreshold(findings, 'low')).toBe(true);
    expect(exceedsThreshold(findings, 'high')).toBe(false);
  });

  it('conta por gravidade', () => {
    expect(summarize(findings)).toEqual({ total: 2, critical: 0, high: 0, medium: 1, low: 1, info: 0 });
  });
});
