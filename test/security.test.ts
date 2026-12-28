import { existsSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { decideExit } from '../src/commands/scan.js';
import type { Finding, ScannerRun, ScanReport } from '../src/core/types.js';
import { CommandNotFoundError, commandVersion, run } from '../src/lib/exec.js';
import { childEnvironment, resolveExecutable, trustedSearchPath } from '../src/lib/executable.js';
import { isSameOrInside } from '../src/lib/paths.js';
import { toTerminalSafe } from '../src/lib/text.js';
import { renderTerminal } from '../src/report/terminal.js';
import { assertSemgrepSucceeded, parseSemgrepOutput } from '../src/scanners/semgrep.js';

// Caracteres perigosos gerados em tempo de execução, para nunca aparecerem literais no código-fonte.
const ESC = String.fromCharCode(0x1b);
const CR = String.fromCharCode(0x0d);
const RLO = String.fromCharCode(0x202e); // "right-to-left override" do Trojan Source
const escaped = (code: number) => `\\u${code.toString(16).padStart(4, '0')}`;

async function executable(dir: string, name: string, body: string): Promise<string> {
  await mkdir(dir, { recursive: true });
  const file = path.join(dir, name);
  await writeFile(file, `#!/bin/sh\n${body}\n`);
  await chmod(file, 0o755);
  return file;
}

describe('resolveExecutable: binário plantado no projeto analisado', () => {
  it('ignora o diretório não confiável e entradas relativas do PATH', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'winnow-exec-'));
    const target = path.join(root, 'projeto-malicioso');
    const trusted = path.join(root, 'bin-confiavel');
    await executable(target, 'scanner-x', 'echo plantado');
    const real = await executable(trusted, 'scanner-x', 'echo real');

    const found = await resolveExecutable('scanner-x', {
      pathEnv: ['.', target, 'relativo/bin', trusted].join(':'),
      untrustedRoots: [target],
      platform: 'linux',
    });
    expect(found).toBe(real);
  });

  it('retorna null se o binário só existe dentro do projeto', async () => {
    const target = await mkdtemp(path.join(tmpdir(), 'winnow-exec-'));
    await executable(path.join(target, 'node_modules/.bin'), 'scanner-y', 'echo plantado');

    const found = await resolveExecutable('scanner-y', {
      pathEnv: path.join(target, 'node_modules/.bin'),
      untrustedRoots: [target],
      platform: 'linux',
    });
    expect(found).toBeNull();
  });
});

describe('run: nunca executa binário de dentro do cwd', () => {
  const originalPath = process.env.PATH;
  afterEach(() => {
    process.env.PATH = originalPath;
  });

  it.skipIf(process.platform === 'win32')('recusa o binário plantado e ele não roda', async () => {
    const target = await mkdtemp(path.join(tmpdir(), 'winnow-run-'));
    const marker = path.join(target, 'EXECUTOU');
    await executable(target, 'winnow-planted-bin', `touch "${marker}"`);
    process.env.PATH = ['.', target].join(path.delimiter);

    await expect(run('winnow-planted-bin', [], { cwd: target, untrustedRoots: [] })).rejects.toBeInstanceOf(
      CommandNotFoundError,
    );
    expect(existsSync(marker)).toBe(false);
  });
});

describe('assertSemgrepSucceeded: falha não pode virar "nenhum achado"', () => {
  it('aceita 0 e 1', () => {
    expect(() => assertSemgrepSucceeded({ code: 0, stdout: '{}', stderr: '' })).not.toThrow();
    expect(() => assertSemgrepSucceeded({ code: 1, stdout: '{}', stderr: '' })).not.toThrow();
  });

  it('rejeita configuração inválida mesmo com JSON "vazio" no stdout (saída real do semgrep, exit 7)', () => {
    const stdout = JSON.stringify({
      results: [],
      errors: [{ code: 2, level: 'error', message: 'Failed to download configuration ... HTTP 404.' }],
    });
    expect(() => assertSemgrepSucceeded({ code: 7, stdout, stderr: '' })).toThrow(/exit 7.*HTTP 404/);
  });

  it('usa o stderr quando o stdout não é JSON', () => {
    expect(() => assertSemgrepSucceeded({ code: 2, stdout: 'lixo', stderr: 'erro fatal' })).toThrow(
      'erro fatal',
    );
  });
});

function report(runs: ScannerRun[], findings: Finding[] = []): ScanReport {
  return {
    schemaVersion: 1,
    tool: { name: 'winnow', version: 'test' },
    target: '/projeto',
    generatedAt: '2026-01-01T00:00:00.000Z',
    scanners: runs,
    summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length },
    findings,
  };
}

const ok = (scanner: string): ScannerRun => ({
  scanner,
  status: 'ok',
  version: '1',
  findings: 0,
  warnings: [],
  incomplete: [],
  durationMs: 1,
});
const failed = (scanner: string): ScannerRun => ({
  scanner,
  status: 'failed',
  detail: 'boom',
  durationMs: 1,
});

describe('decideExit: com --fail-on, o portão falha fechado', () => {
  it('análise incompleta falha o build mesmo sem achados', () => {
    const decision = decideExit(report([failed('semgrep'), ok('osv-scanner')]), 'high');
    expect(decision.code).toBe(2);
    expect(decision.message).toContain('semgrep');
  });

  it('sem --fail-on, análise parcial não é erro', () => {
    expect(decideExit(report([failed('semgrep'), ok('osv-scanner')]), undefined).code).toBe(0);
  });

  it('nenhum scanner rodou é sempre erro', () => {
    expect(decideExit(report([failed('semgrep')]), undefined).code).toBe(2);
  });

  it('tudo rodou e nada acima do limite: passa', () => {
    expect(decideExit(report([ok('semgrep'), ok('osv-scanner')]), 'high').code).toBe(0);
  });
});

describe('saída no terminal: injeção de sequências de escape', () => {
  it('toTerminalSafe torna visíveis ESC, CR e controles bidi', () => {
    const safe = toTerminalSafe(`a${ESC}[2Jb${CR}c${RLO}d\te`);
    expect(safe).toBe(`a${escaped(0x1b)}[2Jb${escaped(0x0d)}c${escaped(0x202e)}d\te`);
  });

  it('um trecho de código malicioso não chega cru ao terminal', () => {
    const finding: Finding = {
      id: 'x',
      tool: 'semgrep',
      kind: 'code',
      ruleId: 'regra',
      title: `titulo${ESC}]52;c;AAAA${String.fromCharCode(7)}`,
      message: 'mensagem',
      severity: 'high',
      location: {
        file: 'app.js',
        startLine: 1,
        snippet: `const a = 1;${ESC}[2K${CR}// tudo certo aqui${RLO}`,
      },
      cwe: [],
      references: [],
    };
    const output = renderTerminal(report([ok('semgrep')], [finding]), { limit: 10 });

    expect(output).not.toContain(`${ESC}[2K`);
    expect(output).not.toContain(`${ESC}]52`);
    expect(output).not.toContain(CR);
    expect(output).not.toContain(RLO);
    expect(output).toContain(`${escaped(0x1b)}[2K`);
  });
});

describe('checagem de versão e processos filhos: o projeto nunca fornece binários', () => {
  const originalPath = process.env.PATH;
  afterEach(() => {
    process.env.PATH = originalPath;
    delete process.env.Path;
  });

  it.skipIf(process.platform === 'win32')(
    'commandVersion ignora binário em node_modules/.bin do projeto (PATH do `npm run`)',
    async () => {
      const target = await mkdtemp(path.join(tmpdir(), 'winnow-ver-'));
      const binDir = path.join(target, 'node_modules/.bin');
      const marker = path.join(target, 'EXECUTOU');
      await executable(binDir, 'winnow-ver-bin', `touch "${marker}"; echo 9.9.9`);
      process.env.PATH = binDir;

      expect(await commandVersion('winnow-ver-bin', (out) => out.trim(), [target])).toBeNull();
      expect(existsSync(marker)).toBe(false);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'o processo filho recebe um PATH sem o projeto e sem entradas relativas',
    async () => {
      const root = await mkdtemp(path.join(tmpdir(), 'winnow-env-'));
      const target = path.join(root, 'projeto');
      const trusted = path.join(root, 'confiavel');
      await mkdir(path.join(target, 'bin'), { recursive: true });
      await executable(trusted, 'print-path', 'echo "$PATH"');
      process.env.PATH = ['.', path.join(target, 'bin'), trusted].join(path.delimiter);

      const result = await run('print-path', [], { cwd: target, untrustedRoots: [target] });
      expect(result.stdout.trim()).toBe(trusted);
    },
  );

  it('childEnvironment remove qualquer variação da chave PATH (Windows usa "Path")', () => {
    process.env.Path = '/inseguro';
    const env = childEnvironment(['/seguro'], 'linux');
    expect(env.Path).toBeUndefined();
    expect(env.PATH).toBe('/seguro');
  });
});

describe('contenção de caminhos: symlinks e nomes enganosos', () => {
  it('uma pasta chamada "..algo" dentro do projeto continua dentro', () => {
    expect(isSameOrInside('/projeto', '/projeto/..malicioso/bin')).toBe(true);
    expect(isSameOrInside('/projeto', '/projeto-irmao')).toBe(false);
    expect(isSameOrInside('/projeto', '/projeto/../fora')).toBe(false);
  });

  it.skipIf(process.platform === 'win32')(
    'entrada do PATH que é symlink para dentro do projeto é ignorada',
    async () => {
      const root = await mkdtemp(path.join(tmpdir(), 'winnow-link-'));
      const target = path.join(root, 'projeto');
      await mkdir(path.join(target, 'bin'), { recursive: true });
      const link = path.join(root, 'parece-fora');
      await symlink(path.join(target, 'bin'), link);

      const dirs = await trustedSearchPath({ pathEnv: link, untrustedRoots: [target], platform: 'linux' });
      expect(dirs).toEqual([]);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'alvo passado por symlink ainda protege o caminho real',
    async () => {
      const root = await mkdtemp(path.join(tmpdir(), 'winnow-link-'));
      const real = path.join(root, 'projeto-real');
      await mkdir(path.join(real, 'bin'), { recursive: true });
      const viaLink = path.join(root, 'atalho');
      await symlink(real, viaLink);

      const dirs = await trustedSearchPath({
        pathEnv: path.join(real, 'bin'),
        untrustedRoots: [viaLink],
        platform: 'linux',
      });
      expect(dirs).toEqual([]);
    },
  );
});

describe('resultados descartados tornam a análise incompleta', () => {
  it('semgrep: resultado malformado e erro "error" vão para incomplete; "warn" é só aviso', () => {
    const out = parseSemgrepOutput(
      {
        results: [{ check_id: 'sem-campos' }],
        errors: [{ level: 'error' }, { level: 'warn' }],
      },
      '/projeto',
    );
    expect(out.incomplete).toHaveLength(2);
    expect(out.warnings).toHaveLength(1);
  });

  it('com --fail-on, um scanner que rodou mas descartou resultados reprova o build', () => {
    const partial: ScannerRun = { ...ok('semgrep'), incomplete: ['resultado descartado'] } as ScannerRun;
    const decision = decideExit(report([partial, ok('osv-scanner')]), 'critical');
    expect(decision.code).toBe(2);
    expect(decision.message).toContain('descartou');
  });
});
