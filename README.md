<div align="center">

# 🌾 Winnow

**Triagem de segurança para código legado e atual.**
Do ruído dos scanners ao que realmente importa.

[![CI](https://github.com/GabrielLima2803/winnow/actions/workflows/ci.yml/badge.svg)](https://github.com/GabrielLima2803/winnow/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/node-%E2%89%A520-339933?logo=node.js&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6?logo=typescript&logoColor=white)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)

<img src="docs/demo/demo.gif" alt="Demonstração do Winnow no terminal: doctor, scan do app vulnerável, saída em JSON e uso no CI" width="900">

</div>

> _winnow_ (inglês): joeirar, separar o grão da palha.

---

## O problema

Rode um scanner de segurança num código legado e você recebe **centenas de
alertas**. Metade é falso positivo, vários são o mesmo problema reportado duas
vezes, e as falhas que realmente importam ficam enterradas no meio.

O app de exemplo deste repositório tem **68 linhas** e gera **62 alertas**:

- O command injection e o `eval` com entrada do usuário aparecem **depois de
  ~20 CVEs** de dependências transitivas.
- O SQL Injection da linha 19? **Nenhum scanner viu.**
- O mesmo path traversal foi reportado **duas vezes**, por regras diferentes.

O Winnow roda os scanners que você já conhece, junta tudo num formato único e
(na próxima fase) usa IA para responder a pergunta que nenhum scanner responde:
**por onde eu começo?**

## Demonstração

O vídeo acima mostra quatro cenas, todas reproduzíveis com
[`docs/demo/demo.sh`](docs/demo/demo.sh):

| #   | Cena                                                       | Comando                                       |
| --- | ---------------------------------------------------------- | --------------------------------------------- |
| 1   | Quais scanners estão instalados                            | `winnow doctor`                               |
| 2   | 62 alertas em um app de 68 linhas, ordenados por gravidade | `winnow scan examples/vulnerable-app`         |
| 3   | O formato unificado, pronto para a IA                      | `winnow scan … -f json \| jq '.findings[0]'`  |
| 4   | Quebrando o build no CI                                    | `winnow scan … --fail-on critical` → exit `1` |

<details>
<summary><b>Ver o relatório em imagem estática</b></summary>
<br>
<img src="docs/demo/scan.png" alt="Relatório do Winnow: 62 achados, 1 crítico, 23 altos" width="900">
</details>

## O que ele faz hoje (v0.1)

- 🔍 Roda **[Semgrep](https://semgrep.dev)** (falhas no código) e
  **[OSV-Scanner](https://github.com/google/osv-scanner)** (dependências
  vulneráveis em npm, Maven, PyPI, Composer, Go, Cargo…) **em paralelo**.
- 🧩 Normaliza tudo num **formato único** (`Finding`), com gravidade, CWE,
  trecho do código e **ids estáveis** entre execuções.
- 🔗 Agrupa aliases (`GHSA-x` = `CVE-y`) para não contar o mesmo problema duas vezes.
- ⬆️ Recomenda o **upgrade menos arriscado**: a menor versão corrigida, na mesma major.
- 🚦 Sai com código de erro via `--fail-on`, pronto para o CI.
- 🛡️ Um scanner que falha ou não está instalado **não derruba os outros**.

## Instalação

**Requisitos:** Node.js 20+, [Semgrep](https://semgrep.dev/docs/getting-started/) e
[OSV-Scanner](https://github.com/google/osv-scanner/releases).

```bash
# scanners
pipx install semgrep
# osv-scanner: baixe o binário em https://github.com/google/osv-scanner/releases

# winnow
git clone https://github.com/GabrielLima2803/winnow.git
cd winnow
npm install
npm run build
npm link            # opcional: deixa o comando `winnow` disponível no terminal

winnow doctor       # confere se está tudo certo
```

## Uso

```bash
# relatório no terminal
winnow scan caminho/do/projeto

# relatório completo em JSON
winnow scan . --output winnow-report.json

# só dependências, e quebrar o CI se houver algo alto ou crítico
winnow scan . --scanners osv-scanner --fail-on high

# regras do Semgrep focadas no OWASP Top 10
winnow scan . --semgrep-config p/owasp-top-ten
```

| Opção                    | Padrão                | Descrição                                                                         |
| ------------------------ | --------------------- | --------------------------------------------------------------------------------- |
| `-f, --format`           | `terminal`            | `terminal` ou `json`                                                              |
| `-o, --output <arquivo>` | —                     | salva o relatório completo em JSON                                                |
| `-s, --scanners`         | `semgrep,osv-scanner` | quais scanners rodar                                                              |
| `--semgrep-config`       | `p/default`           | ruleset (`p/owasp-top-ten`, `./regras.yml`…)                                      |
| `--fail-on <gravidade>`  | —                     | exit `1` se houver achado com essa gravidade ou maior                             |
| `--strict`               | —                     | com `--fail-on`, arquivos que o scanner não conseguiu ler também reprovam o build |
| `--limit <n>`            | `30`                  | achados exibidos no terminal                                                      |
| `--timeout <min>`        | `20`                  | tempo máximo por scanner                                                          |

**Códigos de saída:** `0` ok · `1` limite do `--fail-on` atingido · `2` erro de uso, de execução ou análise incompleta com `--fail-on`.

### No GitHub Actions

Enquanto a Action oficial não sai (fase 4), dá para rodar a partir do código-fonte:

```yaml
- run: pipx install semgrep
- run: |
    git clone --depth 1 https://github.com/GabrielLima2803/winnow.git "$RUNNER_TEMP/winnow"
    npm ci --ignore-scripts --prefix "$RUNNER_TEMP/winnow"
    npm run build --prefix "$RUNNER_TEMP/winnow"
- run: node "$RUNNER_TEMP/winnow/dist/cli.js" scan . --scanners semgrep --fail-on high
```

> O Winnow ainda **não está publicado no npm**. O pacote `winnow` que existe lá
> é outro projeto, então não use `npx winnow`.

## Como funciona

```mermaid
flowchart LR
    A[Seu projeto] --> B[Semgrep]
    A --> C[OSV-Scanner]
    B -->|JSON| D[Adaptador + Zod]
    C -->|JSON| E[Adaptador + Zod]
    D --> F[Finding unificado]
    E --> F
    F --> G[Deduplica · ordena · anexa trecho]
    G --> H[Terminal]
    G --> I[JSON]
    G -.->|fase 2| J[Triagem com IA]
```

Cada scanner tem um **adaptador** que valida a saída com Zod e converte para o
formato `Finding`. Adicionar um scanner novo (gitleaks, trivy, bandit…) é
escrever um adaptador e registrá-lo em uma linha em `src/scanners/index.ts`.

<details>
<summary><b>Exemplo de um <code>Finding</code></b></summary>

```json
{
  "id": "c31f899b1c4422f4",
  "tool": "semgrep",
  "kind": "code",
  "ruleId": "javascript.lang.security.detect-child-process.detect-child-process",
  "title": "detect child process",
  "severity": "high",
  "confidence": "low",
  "location": {
    "file": "server.js",
    "startLine": 25,
    "endLine": 25,
    "snippet": "  exec('ping -c 1 ' + req.query.host, (err, stdout) => {"
  },
  "cwe": ["CWE-78"]
}
```

</details>

### Arquitetura

```
src/
├── cli.ts          # entrada: declara os comandos e repassa
├── commands/       # scan, doctor (opções validadas com Zod)
├── core/           # Finding (o contrato que a IA vai consumir) e o orquestrador
├── scanners/       # adaptadores: JSON do Semgrep / OSV-Scanner → Finding
├── report/         # saída no terminal
└── lib/            # exec sem shell, caminhos, versões, texto
```

## Segurança e privacidade

Uma ferramenta de segurança precisa ser segura ela mesma:

- **Sem shell:** os scanners rodam com `execFile`, então nenhum argumento vira comando.
- **O projeto analisado não é confiável:** os binários dos scanners são
  resolvidos para um caminho absoluto **fora** do projeto, então um repositório
  com um `semgrep.exe` falso na raiz nunca é executado.
- **Falha fechada:** um scanner que falhou nunca vira "nenhum achado". Com
  `--fail-on`, uma análise incompleta **reprova** o build: scanner que não
  rodou, resultado descartado, timeout, ou dependências declaradas (ex.:
  `package.json`) sem lockfile para analisar. Erro de sintaxe num arquivo é só
  aviso, porque é comum em código legado; use `--strict` para reprovar também.
- **Entrada não confiável:** a saída dos scanners é validada com Zod. Um
  resultado malformado vira um aviso, não um crash.
- **Terminal seguro:** sequências de escape ANSI e caracteres bidirecionais
  ([Trojan Source](https://trojansource.codes/)) vindos do código analisado são
  exibidos como texto, nunca interpretados.
- **Path traversal:** um caminho vindo da saída de um scanner nunca lê arquivos fora do projeto.
- **Seu código fica na sua máquina:** o Semgrep roda com `--metrics=off`, e o
  OSV-Scanner envia ao [osv.dev](https://osv.dev) apenas **nome e versão dos
  pacotes**. A triagem com IA vai ter **modo local (Ollama)**.
- **Supply chain:** dependências com versão exata e GitHub Actions fixadas por hash de commit.

## Roadmap

- [x] **Fase 1:** scanners + formato unificado + CLI
- [ ] **Fase 2:** triagem com IA: falso positivo? explorável? alcançável por
      uma rota pública? Relatório priorizado e sugestão de correção
- [ ] **Fase 3:** mapa de dívida de segurança, cruzando gravidade, exposição e
      frequência de mudança no git
- [ ] **Fase 4:** GitHub Action que comenta no PR e detecta **regressões**
      (quando alguém remove uma proteção)

## Desenvolvimento

```bash
npm install        # dependências + git hooks
npm run check      # formatação, lint, tipos e testes (o mesmo que o CI roda)
npm run lint:fix   # corrige o que for automático
npm run dev -- scan examples/vulnerable-app
```

O padrão de código (estrutura, nomes, erros, regras de segurança, commits) está
em **[CONVENTIONS.md](CONVENTIONS.md)**.

| Ferramenta                                                                 | Para quê                                                |
| -------------------------------------------------------------------------- | ------------------------------------------------------- |
| [Biome](https://biomejs.dev)                                               | formatação + lint                                       |
| [Oxlint](https://oxc.rs) + tsgolint                                        | lint com informação de tipos no TypeScript 7            |
| [Vitest](https://vitest.dev)                                               | testes, com saídas **reais** dos scanners como fixtures |
| [Lefthook](https://lefthook.dev) + [Commitlint](https://commitlint.js.org) | git hooks e Conventional Commits                        |

> ⚠️ [`examples/vulnerable-app`](examples/vulnerable-app) é **propositalmente
> vulnerável**: serve só como alvo de demonstração. Nunca rode esse app exposto na rede.

## Licença

[MIT](LICENSE)
