#!/bin/bash
# Rev1.7 focused read-only Homebrew metadata intake. Run in a child shell.
# No selected interpreter, hook, Git, Go, Pipenv or product execution.
set -u
if [ "$(/usr/bin/uname -s)" != Darwin ] || [ "$(/usr/bin/uname -m)" != arm64 ]; then
  printf '%s\n' 'BLOCKED_WRONG_HOST' 'NATIVE=NOT_RUN'
  exit 2
fi
printf '%s\n' 'EVIDENCE=REV17_HOME_BREW_METADATA_CANDIDATE_ONLY' 'NATIVE=NOT_RUN'
metadata() {
  local p="$1"
  if [ -L "$p" ]; then
    printf 'LINK\t%s\t' "$p"
    /usr/bin/readlink "$p" || return 1
  elif [ ! -e "$p" ]; then
    printf 'ABSENT\t%s\n' "$p"
    return 0
  fi
  printf 'META\t%s\t' "$p"
  /usr/bin/stat -f '%d %i %u %g %Lp %HT' "$p" || return 1
}
trace() {
  local p="$1" part cur="" physical
  local -a components
  printf 'TRACE_BEGIN\t%s\n' "$p"
  IFS=/ read -r -a components <<< "$p"
  for part in "${components[@]}"; do
    [ -n "$part" ] || continue
    cur="$cur/$part"
    metadata "$cur" || return 1
    if [ ! -e "$cur" ] && [ ! -L "$cur" ]; then break; fi
  done
  if [ -d "$p" ]; then
    physical=$(cd -P -- "$p" && /bin/pwd -P) || return 1
    printf 'PHYSICAL\t%s\t%s\n' "$p" "$physical"
    metadata "$physical" || return 1
  fi
  printf 'TRACE_END\t%s\n' "$p"
}
base=/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14
pipenv=/opt/homebrew/Cellar/pipenv/2026.7.1/libexec
opt=/opt/homebrew/opt/python@3.14/Frameworks/Python.framework/Versions/3.14
errors=0
for p in /opt/homebrew/Cellar /opt/homebrew/opt /opt/homebrew/lib \
  "$pipenv" "$pipenv/bin" /opt/homebrew/opt/python@3.14 "$opt" \
  "$base/bin" /opt/homebrew/opt/python@3.14/bin \
  /opt/homebrew/Cellar/python@3.14/3.14.7/lib/python3.14/site-packages \
  /opt/homebrew/lib/python3.14/site-packages \
  /opt/homebrew/opt/certifi/lib/python3.14/site-packages \
  /opt/homebrew/opt/python-tk@3.14/libexec /opt/homebrew/opt/python-gdbm@3.14/libexec; do
  trace "$p" || errors=$((errors+1))
done
for prefix in "$base" "$pipenv" "$opt"; do
  for lib in lib lib64; do
    for suffix in '' /python3.14 /python3.14/site-packages /python3.14/lib-dynload; do
      trace "$prefix/$lib$suffix" || errors=$((errors+1))
    done
    metadata "$prefix/$lib/python314.zip" || errors=$((errors+1))
  done
done
printf 'READ_ERRORS=%s\n' "$errors"
printf '%s\n' 'STATUS=INPUT_CANDIDATE_NOT_QUALIFIED' 'NATIVE=NOT_RUN'
[ "$errors" -eq 0 ]
