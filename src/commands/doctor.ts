import pc from 'picocolors';
import { untrustedRootsForWorkingDirectory } from '../lib/project-roots.js';
import { buildScanners, SCANNER_NAMES } from '../scanners/index.js';

/** Verifica quais scanners estão instalados. Retorna o exit code. */
export async function doctorCommand(): Promise<number> {
  const scanners = buildScanners(SCANNER_NAMES, { semgrepConfig: 'p/default' });
  // Se o diretório atual for um projeto, ele não é confiável: o binário nunca é buscado nele.
  const untrustedRoots = await untrustedRootsForWorkingDirectory(process.cwd());
  const versions = await Promise.all(scanners.map((scanner) => scanner.version({ untrustedRoots })));

  let missing = 0;
  scanners.forEach((scanner, index) => {
    const version = versions[index];
    const name = scanner.name.padEnd(12);
    if (version) {
      process.stdout.write(`${pc.green('✔')} ${name} ${pc.dim(version)}\n`);
    } else {
      missing += 1;
      process.stdout.write(`${pc.red('✖')} ${name} ${pc.dim(`instale com: ${scanner.installHint}`)}\n`);
    }
  });

  return missing === 0 ? 0 : 1;
}
