#!/usr/bin/env bash
# Sessão roteirizada usada para gravar o GIF do README.
# Regravar:
#   npm run build
#   asciinema rec --cols 118 --rows 40 -c docs/demo/demo.sh docs/demo/demo.cast
#   agg --theme github-dark --font-family "Adwaita Mono" docs/demo/demo.cast docs/demo/demo.gif
set -u
cd "$(dirname "$0")/../.."

winnow() { node dist/cli.js "$@"; }

prompt() { printf '\033[1;32m❯\033[0m '; }

type_cmd() {
  prompt
  local text="$1"
  for ((i = 0; i < ${#text}; i++)); do
    printf '%s' "${text:i:1}"
    sleep 0.035
  done
  sleep 0.5
  printf '\n'
}

comment() {
  printf '\033[2;3m# %s\033[0m\n' "$1"
  sleep 1.3
}

pause() { sleep "${1:-2}"; }

clear
comment "1. Quais scanners estão instalados?"
type_cmd "winnow doctor"
winnow doctor
pause 2.5

clear
comment "2. Um app de 68 linhas, propositalmente vulnerável. Quantos alertas ele gera?"
type_cmd "winnow scan examples/vulnerable-app --limit 4"
winnow scan examples/vulnerable-app --limit 4
pause 6

clear
comment "3. Tudo sai num formato único, pronto para a triagem com IA"
type_cmd "winnow scan examples/vulnerable-app -s semgrep -f json | jq '.findings[0]'"
winnow scan examples/vulnerable-app -s semgrep -f json 2>/dev/null | jq -C '.findings[0]'
pause 6

clear
comment "4. No CI: quebra o build se houver vulnerabilidade crítica"
type_cmd "winnow scan examples/vulnerable-app -s osv-scanner --fail-on critical --limit 1"
winnow scan examples/vulnerable-app -s osv-scanner --fail-on critical --limit 1
code=$?
type_cmd 'echo $?'
echo "$code"
pause 4
