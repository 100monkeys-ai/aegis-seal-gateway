#!/usr/bin/env bash
# A small runner for the deployment scripts' tests. Each test file defines
# functions named test_*; run_tests runs every one of them in its own bash
# process with this harness and the file sourced, so no test sees another's
# state.
# A test fails by returning non-zero; the assert_* helpers print the reason.

assert_eq() {
  local expected="$1" actual="$2" what="$3"
  if [[ "$expected" != "$actual" ]]; then
    printf '    %s\n    expected: %s\n    actual:   %s\n' "$what" "$(printf '%q' "$expected")" "$(printf '%q' "$actual")"
    return 1
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" what="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    printf '    %s\n    expected to contain: %s\n    in: %s\n' "$what" "$needle" "$haystack"
    return 1
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" what="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    printf '    %s\n    expected not to contain: %s\n    in: %s\n' "$what" "$needle" "$haystack"
    return 1
  fi
}

# run_tests FILE: run every test_* function defined by FILE. Prints one line
# per test and returns the number of failures (capped at 255 by the shell).
run_tests() {
  local file="$1" name failures=0 count=0 output
  local -a names
  mapfile -t names < <(bash -c "source '$file' >/dev/null 2>&1; declare -F" | awk '$3 ~ /^test_/ {print $3}')
  for name in "${names[@]}"; do
    count=$((count + 1))
    # A fresh bash per test: `set -e` is ignored inside an `if` condition,
    # including in its subshells, so an assertion failing mid-test would
    # not stop the test if it ran in one. In a new process it does.
    if output="$(bash -c 'set -euo pipefail; source "$1"; source "$2"; "$3"' _ \
      "${BASH_SOURCE[0]}" "$file" "$name" 2>&1)"; then
      echo "ok   ${name}"
    else
      failures=$((failures + 1))
      echo "FAIL ${name}"
      [[ -z "$output" ]] || printf '%s\n' "$output"
    fi
  done
  if ((count == 0)); then
    echo "FAIL ${file##*/} defines no test_* function"
    return 1
  fi
  echo "# ${file##*/}: ${count} run, $((count - failures)) passed, ${failures} failed"
  return "$failures"
}
