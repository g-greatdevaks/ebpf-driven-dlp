#!/usr/bin/env bash
# Mounts the BPF file system in the worker node, once. The agent keeps the
# guard there under a name (-pin), so that the guard stays attached while the
# agent restarts.
#
# The mount must not be repeated: a second BPF file system mounted over the
# first hides the kept guard from the next agent, which then refuses to start
# for that port. If that has happened, 'make reset-guard' recovers.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker
require_cluster

docker exec "$NODE" sh -c 'grep -q " /sys/fs/bpf bpf " /proc/mounts || mount -t bpf bpf /sys/fs/bpf'
mounts=$(docker exec "$NODE" sh -c 'grep -c " /sys/fs/bpf bpf " /proc/mounts || true')
echo "BPF file systems mounted at /sys/fs/bpf in $NODE: $mounts"
[ "$mounts" = 1 ] || fail "expected exactly one mount; run 'make reset-guard'"
