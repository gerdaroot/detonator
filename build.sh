#!/bin/bash
# Build everything: sandbox image, samples, and the macOS Swift client.
set -e
cd "$(dirname "$0")"

echo "[1/3] building sandbox image (compiles the C monitor inside)…"
docker build --platform linux/amd64 -f sandbox/Dockerfile -t detonator-sandbox . >/dev/null
echo "      detonator-sandbox ready ($(docker images detonator-sandbox --format '{{.Size}}'))"

echo "[2/3] compiling test samples (in a gcc container)…"
docker run --rm --platform linux/amd64 -v "$PWD/samples":/s -w /s gcc:13 \
  sh -c 'cc -O0 -o benign benign.c && cc -O0 -o fakemal fakemal.c' >/dev/null
echo "      samples/benign, samples/fakemal ready"

echo "[3/3] building macOS Swift client…"
if command -v swiftc >/dev/null 2>&1; then
  swiftc -O -o client/detonate client/Detonate.swift
  echo "      client/detonate ready"
else
  echo "      (swiftc not found — skipping client, orchestrator still works)"
fi
echo "done."
