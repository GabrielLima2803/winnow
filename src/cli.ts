#!/usr/bin/env node
/**
 * Ponto de entrada: só declara os comandos e repassa para src/commands.
 * Nenhuma regra de negócio mora aqui.
 */
import { readFileSync } from 'node:fs';
import { Command, CommanderError, InvalidArgumentError, Option } from 'commander';
import pc from 'picocolors';
import { doctorCommand } from './commands/doctor.js';
import { DEFAULT_SCANNERS, EXIT_CODE, scanCommand, stderrLine } from './commands/scan.js';
import { SEVERITIES } from './core/types.js';
import { errorMessage } from './lib/errors.js';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
  version: string;
};

function positiveInt(value: string): number {
  const parsed = Number.parseInt(value, 10);
  if (Number.isInteger(parsed) && parsed > 0) return parsed;
  throw new InvalidArgumentError('precisa ser um inteiro positivo');
}

const program = new Command()
  .name('winnow')
  .description('Triagem de segurança para código legado e atual: do ruído dos scanners ao que importa.')
  .version(version)
  // Erro de uso deve sair com 2 (o 1 é reservado para "achados acima do --fail-on").
  .exitOverride();

program
  .command('scan')
  .description('roda os scanners no diretório e gera um relatório unificado')
  .argument('[path]', 'diretório a analisar', '.')
  .addOption(
    new Option('-f, --format <format>', 'formato no stdout')
      .choices(['terminal', 'json'])
      .default('terminal'),
  )
  .option('-o, --output <file>', 'salva o relatório completo em JSON neste arquivo')
  .option('-s, --scanners <list>', 'scanners a usar, separados por vírgula', DEFAULT_SCANNERS)
  .option(
    '--semgrep-config <config>',
    'ruleset do Semgrep (ex.: p/default, p/owasp-top-ten, ./regras.yml)',
    'p/default',
  )
  .addOption(
    new Option(
      '--fail-on <severity>',
      'sai com código 1 se houver achado com esta gravidade ou maior',
    ).choices(SEVERITIES),
  )
  .option('--strict', 'arquivos que o scanner não conseguiu ler também tornam a análise incompleta')
  .option('--limit <n>', 'máximo de achados exibidos no terminal', positiveInt, 30)
  .option('--timeout <minutes>', 'tempo máximo por scanner, em minutos', positiveInt, 20)
  .action(async (target: string, options: unknown) => {
    process.exitCode = await scanCommand(target, options, version);
  });

program
  .command('doctor')
  .description('verifica quais scanners estão instalados')
  .action(async () => {
    process.exitCode = await doctorCommand();
  });

program.parseAsync().catch((error: unknown) => {
  if (error instanceof CommanderError) {
    // O Commander já imprimiu a mensagem; --help e --version saem com 0.
    process.exitCode = error.exitCode === 0 ? EXIT_CODE.ok : EXIT_CODE.error;
    return;
  }
  process.stderr.write(stderrLine(`erro: ${errorMessage(error)}`, pc.red));
  process.exitCode = EXIT_CODE.error;
});
