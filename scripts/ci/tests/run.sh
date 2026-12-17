#!/usr/bin/env bash
# Runs every deployment/scripts/tests/test-*.sh. Exits non-zero if any test
# fails or if no test ran.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harness.sh
source "$TESTS_DIR/harness.sh"

failed_files=0
ran_files=0
for file in "$TESTS_DIR"/test-*.sh; do
  ran_files=$((ran_files + 1))
  run_tests "$file" || failed_files=$((failed_files + 1))
done

if ((ran_files == 0)); then
  echo "no test files found under ${TESTS_DIR}" >&2
  exit 1
fi
if ((failed_files > 0)); then
  echo "${failed_files} of ${ran_files} test file(s) had failures" >&2
  exit 1
fi
echo "all ${ran_files} test file(s) passed"
