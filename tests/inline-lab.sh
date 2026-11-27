#!/bin/sh
# Runs the inline lab (tests/lab.py) in a throwaway Linux container, then deletes the container's image.
# The build fetches Debian's iproute2, nftables and python3; the tests run without a network, with
# at most 2 CPUs. BASE picks another Debian 13 image to build on. The container shares the host's
# kernel, which needs br_netfilter: Docker Desktop has it built in; on Linux, load it first.
set -eu
cd "$(dirname "$0")/.."
image=pocketfuzz-inline-lab
printf 'FROM %s\nRUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables python3 && rm -rf /var/lib/apt/lists/*\n' \
    "${BASE:-debian:13-slim}" | docker build -q -t "$image" - >/dev/null
trap 'docker rmi "$image" >/dev/null' EXIT
docker run --rm --privileged --network none --cpus 2 -e POCKETFUZZ_INLINE_LAB=1 -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$PWD:/src:ro" -w /src "$image" nice -n 15 python3 -m unittest tests.test_relay_lab tests.test_inline_lab -v
