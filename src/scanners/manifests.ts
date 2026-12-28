import { readdir } from 'node:fs/promises';
import path from 'node:path';

/** Arquivos que declaram dependências. Sem o lockfile correspondente, o OSV-Scanner não consegue analisá-las. */
const MANIFESTS: ReadonlySet<string> = new Set([
  'package.json',
  'requirements.txt',
  'pyproject.toml',
  'Pipfile',
  'setup.py',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'composer.json',
  'Gemfile',
  'go.mod',
  'Cargo.toml',
  'pubspec.yaml',
  'mix.exs',
  'packages.config',
]);

const MANIFEST_PATTERNS = [/\.csproj$/, /\.fsproj$/];

/** Pastas de dependências instaladas ou geradas: não são o projeto. */
const SKIPPED_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'vendor',
  'dist',
  'build',
  'target',
  '.venv',
  'venv',
  '__pycache__',
]);

function isManifest(name: string): boolean {
  return MANIFESTS.has(name) || MANIFEST_PATTERNS.some((pattern) => pattern.test(name));
}

interface DirectoryListing {
  readonly manifests: readonly string[];
  readonly subdirectories: readonly string[];
}

async function listDirectory(dir: string): Promise<DirectoryListing> {
  // Pasta sem permissão de leitura: ignora em vez de abortar a busca.
  const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
  return {
    manifests: entries.filter((e) => e.isFile() && isManifest(e.name)).map((e) => path.join(dir, e.name)),
    subdirectories: entries
      .filter((e) => e.isDirectory() && !SKIPPED_DIRS.has(e.name))
      .map((e) => path.join(dir, e.name)),
  };
}

/**
 * Procura manifestos de dependência até `maxDepth` níveis abaixo do alvo.
 * Retorna caminhos relativos ao alvo (com "/"), no máximo `limit`.
 */
export async function findManifests(target: string, maxDepth = 3, limit = 10): Promise<string[]> {
  const found: string[] = [];
  let level = [target];

  for (let depth = 0; depth <= maxDepth && level.length > 0 && found.length < limit; depth++) {
    const listings = await Promise.all(level.map(listDirectory));
    found.push(...listings.flatMap((listing) => listing.manifests));
    level = listings.flatMap((listing) => listing.subdirectories);
  }

  return found.slice(0, limit).map((file) => path.relative(target, file).split(path.sep).join('/'));
}
