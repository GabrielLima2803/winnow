# Padrão de código do Winnow

Este documento define **como** o código do Winnow é escrito. A regra de ouro:

> **Se dá para automatizar, é automatizado.** O que está aqui e não é checado
> por ferramenta é julgamento: vale na revisão de código.

Baseado no [Google TypeScript Style Guide](https://google.github.io/styleguide/tsguide.html),
no [TypeScript Style Guide (mkosir)](https://mkosir.github.io/typescript-style-guide/)
e nas regras recomendadas do [Biome](https://biomejs.dev/linter/rules/) e do
[typescript-eslint](https://typescript-eslint.io/rules/), adaptados para uma
ferramenta de segurança.

---

## 1. Ferramentas

| O quê                               | Ferramenta                              | Onde está configurado      |
| ----------------------------------- | --------------------------------------- | -------------------------- |
| Formatação                          | [Biome](https://biomejs.dev)            | `biome.json`               |
| Lint geral + organização de imports | Biome                                   | `biome.json`               |
| Lint com informação de tipos        | [Oxlint](https://oxc.rs) + tsgolint     | `.oxlintrc.json`           |
| Tipos                               | TypeScript 7 (`strict`)                 | `tsconfig.json`            |
| Testes                              | [Vitest](https://vitest.dev)            | `test/`                    |
| Git hooks                           | [Lefthook](https://lefthook.dev)        | `lefthook.yml`             |
| Mensagens de commit                 | [Commitlint](https://commitlint.js.org) | `.commitlintrc.json`       |
| CI                                  | GitHub Actions                          | `.github/workflows/ci.yml` |

**Por que dois linters?** O `typescript-eslint` ainda não roda regras com
informação de tipo no TypeScript 7 (o compilador nativo em Go). O Biome é a base
(rápido, formata e faz o lint) e o Oxlint roda **só** as regras que precisam de
tipos, como Promise sem `await` e acesso a valores `any`. Não há regra
duplicada entre os dois.

### Comandos

```bash
npm run check      # tudo que o CI roda: formatação, lint, tipos e testes
npm run lint:fix   # corrige o que for automático (formatação, imports, lint seguro)
npm run format     # só formatação
npm run test:watch # testes em modo watch
```

O `pre-commit` formata e checa os arquivos alterados, o `commit-msg` valida a
mensagem e o `pre-push` roda os testes. **O CI roda `npm run check` e é a
palavra final.**

---

## 2. Estrutura de pastas

```
src/
├── cli.ts          # entrada: declara comandos e repassa. Zero regra de negócio.
├── commands/       # um arquivo por comando: valida opções e orquestra a saída
├── core/           # domínio: tipos, orquestração do scan, regras puras
├── scanners/       # adaptadores: saída de ferramenta externa → Finding
├── report/         # apresentação: Finding → texto/JSON
└── lib/            # utilitários genéricos, sem conhecer o domínio
test/
├── fixtures/       # saídas REAIS de scanners, anonimizadas
└── *.test.ts
```

### Regra de dependência

As setas apontam para quem pode ser importado. **Nunca no sentido contrário.**

```
cli → commands → core, scanners, report → lib
                 scanners → core (só tipos)
                 report   → core
```

- `lib/` não importa nada do projeto.
- `core/` não sabe que existe CLI, terminal ou Commander.
- Um scanner novo é **um arquivo** em `scanners/` mais **uma linha** no registro (`scanners/index.ts`).

### Módulos

- Um módulo tem **um propósito** e o nome diz qual é: `versions.ts`, `paths.ts`.
  **Proibido `utils.ts`/`helpers.ts`**, que viram gaveta de bagunça.
- Dentro de um arquivo, de cima para baixo: imports → constantes → tipos →
  funções internas → exportações principais. Arquivos longos usam separadores
  `// ─── Seção ───`.

---

## 3. Nomes

| Elemento                  | Padrão                            | Exemplo                                  |
| ------------------------- | --------------------------------- | ---------------------------------------- |
| Arquivo                   | `kebab-case.ts`                   | `terminal.ts`, `snippets.ts`             |
| Tipo / interface / classe | `PascalCase`                      | `Finding`, `ScannerRun`                  |
| Função / variável         | `camelCase`                       | `runScan`, `fixedVersions`               |
| Constante fixa de módulo  | `UPPER_SNAKE_CASE`                | `MAX_SNIPPET_LINES`, `SEVERITY_BY_LABEL` |
| Booleano                  | prefixo `is`/`has`/`should`/`can` | `isInside`, `isScannerName`              |
| Função                    | começa com verbo                  | `parseOsvOutput`, `recommendFix`         |
| Conversão                 | `toX` / `xFromY`                  | `toFinding`, `severityFromCvss`          |

- Sem abreviações obscuras: `vulnerabilities`, não `vlns`. São aceitas as
  universais: `id`, `url`, `json`, `cwe`, `pkg`.
- Campos vindos de JSON externo mantêm o nome original (`check_id`,
  `max_severity`) **só dentro do schema Zod**. Ao virar tipo do domínio, viram
  `camelCase`.

---

## 4. TypeScript

### Nunca `any`. Dado externo entra como `unknown` e é validado com Zod.

Tudo que vem de fora (argumentos da CLI, saída de scanner, arquivos, rede) é
**não confiável** e passa por um schema Zod antes de ser usado.

```ts
// ❌ antes: o Commander entrega `any` e ele se espalhava pelo código
.action(async (target, opts) => {
  const scanners = buildScanners(opts.scanners.split(','), ...); // any
})

// ✅ depois: validado na borda, tipado daqui em diante
const scanOptionsSchema = z.object({
  format: z.enum(['terminal', 'json']),
  failOn: z.enum(SEVERITIES).optional(),
  // ...
});
const options = scanOptionsSchema.parse(rawOptions);
```

### Sem non-null assertion (`!`)

O `!` diz "confie em mim" ao compilador e vira crash em produção. Trate o caso:

```ts
// ❌ antes
return vulns.find(isGhsa) ?? vulns[0]!;

// ✅ depois: o retorno admite undefined e quem chama decide
function pickPrimary(vulns: readonly Vulnerability[]): Vulnerability | undefined {
  return vulns.find(isGhsa) ?? vulns[0];
}
```

### Uniões discriminadas para estados

Cada estado carrega só os campos que fazem sentido nele, e o compilador obriga
a tratar todos (`switch-exhaustiveness-check`):

```ts
export type ScannerRun =
  | { status: 'ok'; version: string; findings: number; warnings: readonly string[] }
  | { status: 'skipped' | 'failed'; detail: string };
```

### Outras regras

- **Sem `enum`.** Use `as const` + união: `const SEVERITIES = ['critical', …] as const`.
- **Dados imutáveis.** Campos `readonly` e arrays `readonly T[]` nos tipos do
  domínio. Para "mudar", crie um objeto novo: `{ ...finding, location: { … } }`.
- **Só exports nomeados.** Nada de `export default`.
- **`import type`** para o que é só tipo (o Biome corrige sozinho).
- **Imports do Node com `node:`**: `node:fs/promises`, `node:path`.
- **Funções exportadas declaram o tipo de retorno.** Funções internas podem inferir.
- **`satisfies`** para checar um objeto sem perder o tipo literal (veja `REGISTRY` em `scanners/index.ts`).
- **Classes só para erros.** O resto é função + objeto (`createSemgrepScanner()`).

---

## 5. Funções

- **Pequenas e com um propósito.** A complexidade cognitiva máxima é **12**
  (checada pelo Biome). Passou do limite? Extraia funções com nome.
- **Retorno antecipado** em vez de `if` aninhado.
- **Até 3 parâmetros.** Acima disso, use um objeto de opções (`ScanOptions`).
- **Prefira funções puras.** Efeitos colaterais (disco, rede, processo) ficam
  nas bordas: `commands/`, `lib/exec.ts`, `core/snippets.ts`.
- **Prefira `map`/`filter`/`flatMap`** a laços com `push` quando o resultado for uma transformação.

```ts
// ❌ antes: complexidade 21, quatro laços aninhados
for (const v of vulns)
  for (const affected of v.affected ?? [])
    for (const range of affected.ranges ?? [])
      for (const event of range.events) if (typeof event.fixed === 'string') fixed.add(event.fixed);

// ✅ depois: um pipeline que se lê de cima para baixo
const fixed = vulns
  .flatMap((vuln) => vuln.affected ?? [])
  .filter((affected) => !affected.package || affected.package.name === packageName)
  .flatMap((affected) => affected.ranges ?? [])
  .flatMap((range) => range.events)
  .map((event) => event.fixed)
  .filter((version): version is string => typeof version === 'string');
```

`if` sem chaves só quando cabe **numa linha** (`if (!x) return;`). Ocupou duas
linhas? Use chaves ou reescreva.

---

## 6. Erros

- **Nunca engula um erro.** Um `catch` vazio só é aceito quando a falha é o
  resultado esperado, e com comentário explicando.
- **`catch (error: unknown)`** e use `errorMessage(error)` de `lib/errors.ts`.
- **Erros com nome** para casos que alguém trata: `CommandNotFoundError`, `CommandTimeoutError`.
- **Preserve a causa:** `new Error('…', { cause: error })`.
- **Isolamento:** a falha de um scanner vira `status: 'failed'` no relatório e
  nunca derruba os outros.
- **Mensagens para o usuário em pt-BR**, dizendo o que aconteceu e o que fazer.
- **Códigos de saída:** `0` ok · `1` achados acima do `--fail-on` · `2` erro de uso ou execução.

## 7. Async

- Toda Promise é aguardada, retornada ou passada adiante (`no-floating-promises`).
- `async` só quando há `await` (`require-await`).
- Tarefas independentes rodam em paralelo com `Promise.all`.

---

## 8. Segurança

Este é um projeto de segurança, então o próprio código precisa ser exemplar:

1. **Nada de shell.** Processos externos rodam com `execFile` (`lib/exec.ts`),
   nunca com `exec` nem com `shell: true`. Argumentos não viram comando.
2. **O projeto analisado não é confiável.** Binários são resolvidos para um
   caminho absoluto **fora** do alvo, inclusive na checagem de versão e
   resolvendo symlinks (`lib/executable.ts`), e os processos filhos recebem um
   PATH sem o projeto. Por isso `run()` exige `untrustedRoots`: esquecer não compila.
3. **Toda entrada externa é validada** com Zod, inclusive a saída dos scanners.
   Um resultado malformado vira **aviso**, não crash.
4. **Falhe fechado.** Um scanner que falhou nunca vira "nenhum achado": cheque o
   exit code mesmo quando o stdout parece válido. Tudo que deixa algo de fora
   (resultado descartado, timeout, manifesto sem lockfile) vai para
   `incomplete`, não para `warnings`. Com `--fail-on`, análise incompleta
   reprova o build. A única exceção deliberada é erro de sintaxe num arquivo
   (comum em legado), que só reprova com `--strict`.
5. **Texto externo no terminal passa por `toTerminalSafe()`.** Sequências ANSI,
   `\r` e controles bidirecionais (Trojan Source) viram texto visível.
6. **Path traversal:** caminhos vindos de fora passam por `isInside()` antes de
   qualquer leitura.
7. **Privacidade por padrão:** o código analisado nunca sai da máquina sem a
   pessoa pedir (`--metrics=off` no Semgrep; a IA terá modo local).
8. **Nada de segredo no repositório nem no log.** Fixtures são anonimizadas
   (caminhos locais trocados por `/project`). O terminal mostra o alvo como foi
   digitado, não o caminho absoluto.
9. **Dependências com versão exata** (`--save-exact`) e **Actions fixadas por hash**.
10. **Menor privilégio** no CI (`permissions: contents: read`).

---

## 9. Comentários e documentação

- **Comente o porquê, não o quê.** O código diz o que faz; o comentário diz por
  que foi feito assim.

```ts
// ❌ incrementa o contador
missing += 1;

// ✅ explica uma decisão que não é óbvia
// --metrics=off: nada sobre o seu código é enviado à Semgrep.
```

- **JSDoc curto** (`/** … */`) em toda exportação cujo nome não basta.
- Comentários e mensagens em **pt-BR**; identificadores em **inglês**.
- Nada de código comentado: o histórico do git guarda.

---

## 10. Testes

- Um arquivo de teste por área (`parsers.test.ts`, `scan.test.ts`, `lib.test.ts`).
- **O nome do teste descreve o comportamento**, em pt-BR:
  `'não lê arquivos fora do alvo (path traversal)'`.
- **Parsers são testados com saídas reais** dos scanners (`test/fixtures/`),
  não com JSON inventado.
- **Testes não acessam a rede.** Scanners externos são substituídos por fakes (`fakeScanner`).
- Todo bug corrigido ganha um teste que falharia antes da correção.
- Casos de segurança (path traversal, entrada malformada) **sempre** têm teste.

---

## 11. Git

### Commits: [Conventional Commits](https://www.conventionalcommits.org/pt-br/)

```
<tipo>(<escopo opcional>): <descrição no imperativo>
```

| Tipo       | Quando                                  |
| ---------- | --------------------------------------- |
| `feat`     | funcionalidade nova                     |
| `fix`      | correção de bug                         |
| `refactor` | muda o código sem mudar o comportamento |
| `test`     | só testes                               |
| `docs`     | só documentação                         |
| `chore`    | build, dependências, configuração       |
| `ci`       | pipeline                                |
| `perf`     | desempenho                              |

```
feat(scanners): adiciona adaptador do gitleaks
fix(osv): recomenda a correção na mesma major
refactor(core): extrai leitura de trechos para snippets.ts
```

### Branches

`feat/triagem-ia`, `fix/osv-sem-grupos`, `docs/convencoes`: tipo + descrição curta.

---

## 12. Checklist do PR

- [ ] `npm run check` passa
- [ ] Comportamento novo tem teste; bug corrigido tem teste de regressão
- [ ] Nenhum `any`, `!` ou `// biome-ignore` sem justificativa no comentário
- [ ] Entrada externa nova passa por schema Zod
- [ ] Respeita a regra de dependência entre pastas
- [ ] README/CONVENTIONS atualizados se algo mudou para quem usa ou contribui
