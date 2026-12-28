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

/**
 * Só pastas de dependências instaladas e de metadados. Pastas como `vendor/`,
 * `build/` ou `target/` são analisadas: podem conter manifestos de verdade, e
 * pular demais é deixar algo de fora.
 */
const SKIPPED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', '.venv', 'venv', '__pycache__']);

/** Limite de segurança para projetos gigantes. Passou disso, a busca não é exaustiva. */
const MAX_DIRECTORIES = 50_000;

function isManifest(name: string): boolean {
  return MANIFESTS.has(name) || MANIFEST_PATTERNS.some((pattern) => pattern.test(name));
}

interface DirectoryListing {
  readonly manifests: readonly string[];
  readonly subdirectories: readonly string[];
  readonly readable: boolean;
}

async function listDirectory(dir: string): Promise<DirectoryListing> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return {
      manifests: entries.filter((e) => e.isFile() && isManifest(e.name)).map((e) => path.join(dir, e.name)),
      subdirectories: entries
        .filter((e) => e.isDirectory() && !SKIPPED_DIRS.has(e.name))
        .map((e) => path.join(dir, e.name)),
      readable: true,
    };
  } catch {
    // Pasta sem permissão de leitura: a busca continua, mas deixa de ser exaustiva.
    return { manifests: [], subdirectories: [], readable: false };
  }
}

export interface ManifestSearch {
  /** Caminhos relativos ao alvo (com "/"), no máximo `limit`. */
  readonly manifests: readonly string[];
  /** false se alguma pasta não pôde ser lida ou o limite de pastas foi atingido. */
  readonly exhaustive: boolean;
}

/**
 * Procura manifestos de dependência em todo o alvo (sem limite de
 * profundidade). Para assim que achar `limit` manifestos: um já basta para
 * saber que existem dependências.
 */
export async function findManifests(target: string, limit = 10): Promise<ManifestSearch> {
  const found: string[] = [];
  let level = [target];
  let visited = 0;
  let exhaustive = true;

  while (level.length > 0 && found.length < limit) {
    if (visited + level.length > MAX_DIRECTORIES) {
      exhaustive = false;
      break;
    }
    visited += level.length;
    const listings = await Promise.all(level.map(listDirectory));
    if (listings.some((listing) => !listing.readable)) exhaustive = false;
    found.push(...listings.flatMap((listing) => listing.manifests));
    level = listings.flatMap((listing) => listing.subdirectories);
  }

  const manifests = found
    .slice(0, limit)
    .map((file) => path.relative(target, file).split(path.sep).join('/'));
  return { manifests, exhaustive };
}
