#!/usr/bin/env bash
# verify-provenance.sh — every release binary must verify against the SLSA
# provenance of its run, for this repository and this tag (#1402).
#
# The provenance of every release up to 1.4.15 fails slsa-verifier: the generator
# was called by commit hash, and slsa-verifier accepts provenance only from a
# generator called by a version tag. Nothing checked it, so the release workflow
# now runs this before any public tag moves.
#
#   scripts/verify-provenance.sh <tag> <provenance> <dir> [source-uri]
#
# <dir> holds nora-linux-amd64 and nora-linux-arm64. A missing provenance file, a
# missing binary, or a binary slsa-verifier rejects is a failure. SLSA_VERIFIER
# names the slsa-verifier binary (default: slsa-verifier on PATH).
set -euo pipefail

usage="usage: verify-provenance.sh <tag> <provenance> <dir> [source-uri]"
tag=${1:?$usage}
provenance=${2:?$usage}
dir=${3:?$usage}
source_uri=${4:-github.com/getnora-io/nora}
verifier=${SLSA_VERIFIER:-slsa-verifier}
binaries="nora-linux-amd64 nora-linux-arm64"

if [ ! -f "$provenance" ]; then
  echo "no provenance: $provenance" >&2
  exit 1
fi

for name in $binaries; do
  binary="$dir/$name"
  if [ ! -f "$binary" ]; then
    echo "no binary: $binary" >&2
    exit 1
  fi
  "$verifier" verify-artifact "$binary" \
    --provenance-path "$provenance" \
    --source-uri "$source_uri" \
    --source-tag "$tag"
done
echo "provenance verified for $tag: $binaries"
