#!/usr/bin/env bash
# test-verify-provenance.sh — self-test for scripts/verify-provenance.sh.
#
# The check runs only when a tag is pushed, so a broken one would be found on a
# release day. A stub slsa-verifier records its arguments: the check must call it
# once per binary with this tag and repository, and must fail when the provenance
# or a binary is missing or when the verifier rejects one of them (#1402).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK="$ROOT/scripts/verify-provenance.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAILURES=0

cat > "$TMP/stub" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
case "$2" in *"$STUB_REJECT"*) [ -n "$STUB_REJECT" ] && exit 1 ;; esac
exit 0
SH
chmod +x "$TMP/stub"

setup() {
  rm -rf "$TMP/case" && mkdir -p "$TMP/case/bin"
  : > "$TMP/case/multiple.intoto.jsonl"
  : > "$TMP/case/bin/nora-linux-amd64"
  : > "$TMP/case/bin/nora-linux-arm64"
  : > "$TMP/log"
}

run() {
  SLSA_VERIFIER="$TMP/stub" STUB_LOG="$TMP/log" STUB_REJECT="${REJECT:-}" \
    "$CHECK" "$@" >"$TMP/out" 2>&1
}

expect() { # <name> <want: pass|fail> <rc>
  local got=fail
  [ "$3" -eq 0 ] && got=pass
  if [ "$got" = "$2" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: want $2, got $got"
    sed 's/^/     /' "$TMP/out"
    FAILURES=$((FAILURES + 1))
  fi
}

args=(v9.9.9 "$TMP/case/multiple.intoto.jsonl" "$TMP/case/bin" github.com/getnora-io/nora)

setup
run "${args[@]}"; rc=$?
expect "both binaries verify" pass $rc
calls=$(wc -l < "$TMP/log")
if [ "$calls" -ne 2 ] \
  || ! grep -q "verify-artifact $TMP/case/bin/nora-linux-amd64 --provenance-path $TMP/case/multiple.intoto.jsonl --source-uri github.com/getnora-io/nora --source-tag v9.9.9" "$TMP/log" \
  || ! grep -q "verify-artifact $TMP/case/bin/nora-linux-arm64 --provenance-path $TMP/case/multiple.intoto.jsonl --source-uri github.com/getnora-io/nora --source-tag v9.9.9" "$TMP/log"; then
  echo "FAIL verifier calls: want one per binary with the tag and repository, got:"
  sed 's/^/     /' "$TMP/log"
  FAILURES=$((FAILURES + 1))
else
  echo "ok   one verifier call per binary, with the tag and repository"
fi

setup
REJECT=nora-linux-arm64 run "${args[@]}"; rc=$?
expect "the verifier rejects one binary" fail $rc

setup
rm "$TMP/case/multiple.intoto.jsonl"
run "${args[@]}"; rc=$?
expect "no provenance" fail $rc
if [ -s "$TMP/log" ]; then
  echo "FAIL no provenance: the verifier was called"
  FAILURES=$((FAILURES + 1))
fi

setup
rm "$TMP/case/bin/nora-linux-arm64"
run "${args[@]}"; rc=$?
expect "one binary missing" fail $rc

setup
run v9.9.9; rc=$?
expect "no provenance argument" fail $rc

if [ "$FAILURES" -ne 0 ]; then
  echo "$FAILURES failure(s)"
  exit 1
fi
echo "verify-provenance self-test passed"
