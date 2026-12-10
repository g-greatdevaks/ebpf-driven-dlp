#!/usr/bin/env bash
# Removes the guard from the kernel of the node. With "deploy" as argument it
# then mounts the BPF file system once and deploys the agents again.
#
# Use it when an agent refuses to start with "a guard for port N is already
# attached in the kernel", which happens after the BPF file system was mounted
# a second time over the one that holds the kept guard.
#
# Steps: delete the two agent DaemonSets and the kernel TLS test agent, wait
# for their pods to go, unmount every BPF file system at /sys/fs/bpf in the
# node (the kept guard goes with the last one), and count the guard programs
# left in the kernel, which should be 0. While this runs, traffic on the
# guarded ports is not inspected.
# Usage: reset-guard.sh [deploy]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl
require_cluster

step "stopping the agents"
k -n dlp-system delete daemonset dlp-agent dlp-agent-large --ignore-not-found
k -n dlp-system delete pod dlp-agent-tls --ignore-not-found
for _ in $(seq 120); do
  left=$(k -n dlp-system get pods -l 'app in (dlp-agent,dlp-agent-large,dlp-agent-tls)' -o name)
  [ -z "$left" ] && break
  sleep 1
done
[ -z "$left" ] || fail "agent pods are still there after 120 seconds: $left"

step "removing the kept guard"
docker exec "$NODE" sh -c 'while grep -q " /sys/fs/bpf bpf " /proc/mounts; do umount /sys/fs/bpf; done; echo "bpf mounts left: $(grep -c " /sys/fs/bpf bpf " /proc/mounts)"'
if docker image inspect "$BUILDER_IMAGE" >/dev/null 2>&1; then
  echo "guard programs left: $(docker run --rm --privileged "$BUILDER_IMAGE" bpftool prog show | grep -c guard_prompt || true)"
else
  echo "guard programs left: not counted (image $BUILDER_IMAGE is not on this host)"
fi

if [ "${1:-}" = deploy ]; then
  "$ROOT/scripts/deploy-guard.sh"
fi
