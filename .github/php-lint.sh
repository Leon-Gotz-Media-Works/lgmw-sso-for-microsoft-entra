#!/usr/bin/env bash
# php -l on every PHP file with the php in PATH.
set -u
failed=0
count=0
while IFS= read -r -d '' file; do
  count=$((count + 1))
  if ! out=$(php -d display_errors=1 -d error_reporting=-1 -l "$file" 2>&1); then
    echo "$out"
    echo "::error file=${file#./}::$(echo "$out" | grep -m1 -iE 'error' | sed 's/^[[:space:]]*//')"
    failed=$((failed + 1))
  elif echo "$out" | grep -qiE 'deprecated|warning'; then
    echo "::warning file=${file#./}::$(echo "$out" | grep -m1 -iE 'deprecated|warning' | sed 's/^[[:space:]]*//')"
  fi
done < <(find . -name '*.php' -not -path './.git/*' -print0)
echo "PHP $(php -r 'echo PHP_VERSION;'): $count files, $failed failed"
test "$failed" -eq 0
