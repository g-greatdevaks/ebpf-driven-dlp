# Experimental Appendix: Kernel TLS and the Kernel Matrix

> [!WARNING]
> **Experimental:** Nothing in this file is part of the supported lab. Kernel TLS masking worked on one kernel version, 7.1.6, and cannot work on kernels that carry a later upstream change. The file records what was tried, what was measured, and why the README recommends a gateway on the Node instead.

## Intent

The supported lab masks plain HTTP on the Node. This appendix answers two further questions:

1. Can the kernel guard mask a prompt and a reply on a connection that goes straight from a Pod to a cloud model over Transport Layer Security (TLS)?
2. On which kernels do the guard's programs load at all?

## Scope

- The kernel TLS results were measured on the test workstation (kernel 7.1.6, x86-64) with agent images 0.12 and 0.14, and on one virtual machine with Debian's 7.1.6-1 cloud kernel.
- The kernel matrix was measured on disposable Compute Engine virtual machines with Secure Boot on, in loopback, with stand-in HTTPS servers.
- The cloud tests used `gemini-3.8-flash` on Google Cloud. All addresses and numbers in the prompts are synthetic.
- Line numbers of kernel source in this file refer to mainline 7.1 unless another version is named.

## Background: Kernel TLS

With [kernel TLS](https://docs.kernel.org/networking/tls.html), an application does the TLS handshake in user space and then hands the session keys to the kernel with the socket options `TLS_TX` (sending) and `TLS_RX` (receiving). From then on, the application writes and reads plain bytes, and the kernel encrypts and decrypts. The two directions are switched on separately.

This matters for a guard at the socket. Under ordinary TLS, the kernel sees only ciphertext, whereas under kernel TLS, the plain bytes pass through the kernel before encryption and after decryption.

## Problem Statement

The guard of the main lab is an `sk_msg` program on sockets that sit in a socket map. Three things had to hold for it to work under kernel TLS:

- The `sk_msg` program must run on the plain bytes before the kernel encrypts them.
- The bytes that it lets through must still be encrypted.
- For replies, a program must see the bytes after the kernel has decrypted them.

## Findings in Sequence

### 1. The Unchanged Guard Breaks a Kernel TLS Connection

| Client uses | Guard | Result |
| :-- | :-- | :-- |
| ordinary TLS | unchanged | connection works; the server saw 3 of 3 items, because the guard sees only ciphertext |
| kernel TLS 1.3 and 1.2 | unchanged | connection breaks; the guard had seen and masked the 3 items |
| kernel TLS 1.3 and 1.2 | kernel TLS build | connection works; the server saw 0 of 3 items, 3 masks |

The cause, as read in the kernel source, is the following: under kernel TLS, a "pass" verdict leads to `tls_push_record`, which encrypts and sends, while a "redirect" verdict hands the plain message to `tcp_bpf_sendmsg_redir`, which writes it to the connection without encrypting (`net/tls/tls_sw.c` lines 921-957, `net/ipv4/tcp_bpf.c` lines 113-123 and 164-174). The guard of the main lab always redirects a message to its own socket, for the reason given in the comment above `pass_tcp` in [`agent/dlp.c`](../agent/dlp.c). The kernel TLS build passes instead.

The kernel TLS build is a separate build of the same source (`-DKERNEL_TLS` in [`agent/gen.go`](../agent/gen.go), selected with the agent flag `-kernel-tls`). A run-time switch inside one program was tried first, and the verifier rejected it.

### 2. Prompt Masking Against the Cloud Model Worked on Kernel 7.1.6

A Pod called `aiplatform.googleapis.com` directly over HTTPS, with no gateway, and asked the model to spell out an address nobody would guess, `q7x.kz3@example.com`. A third agent with `-kernel-tls` guarded port 443 for the sockets of that one Pod.

| Client | Connection | Kernel encrypted the sending | Model's answer | Guard masked |
| :-- | :-- | :-- | :-- | :-- |
| kernel TLS switched on | TLS 1.3, AES-256-GCM | yes | an invented address; the real one is absent | 1 item |
| ordinary TLS | TLS 1.3, AES-256-GCM | no | the real address | 0 items |

In loopback, the same build also masked 256 KiB and 2 MiB prompts over kernel TLS 1.3 and a small prompt over TLS 1.2.

### 3. Reply Masking Under Kernel TLS Worked on Kernel 7.1.6, with Conditions

The kernel TLS build also carries a receive-side program, `guard_reply`, attached to the socket map as a stream verdict program and switched on with `-kernel-tls-receive=true`. The kernel runs such a program on a record after decrypting it (`net/tls/tls_sw.c` lines 2092 and 2205-2207, `net/core/skmsg.c` from line 1009). It uses the same rule tables as the send side.

Against the cloud model, with agent image 0.14:

| Request | Client | The Pod read | Guard masked (sent / received) |
| :-- | :-- | :-- | :-- |
| Prompt contains the address, model asked to spell it out | kernel TLS 1.3 | an invented address; the real one is absent | 1 / 0 |
| Same prompt | ordinary TLS 1.3 | the real address, spelled out | 0 / 0 |
| Model asked to write an address | kernel TLS 1.3 | `****************` | 0 / 1 |
| Same request | ordinary TLS 1.3 | `hana@example.org` | 0 / 0 |

In loopback (27 checks passed): a 64 KiB reply with 131 items was fully masked. In a 1 MiB reply, 2,091 of 2,101 items were fully masked and 10 partly. Each of those 10 lay across a TLS record boundary (16,384 bytes), and the part in the earlier record stayed readable. An ordinary TLS client on the same agent was left alone.

### 4. The Receive Side Fails When Bytes Are Unread at the Switch

With the receive side on, some connections failed with a record error and a kernel warning (`net/tls/tls_strp.c:468`, from `tls_strp_load_anchor_with_queue`). The first observation was "kernel TLS with TLS 1.2 fails, TLS 1.3 works". The virtual machine with kernel 7.1.6 showed that the TLS version is not the cause:

- A connection failed exactly when bytes had already arrived and were unread at the moment the client switched kernel TLS receiving on. The socket-map layer was holding those bytes.
- Over all servers and sizes, 18 of 18 cases with no unread bytes worked, and 18 of 19 cases with unread bytes failed. The one that worked is not explained.
- OpenSSL and Python clients with TLS 1.2 had 45 unread bytes and failed. A Go client with TLS 1.3 had 510 unread bytes and failed. The Go client with TLS 1.2 and the OpenSSL and Python clients with TLS 1.3 had none, worked, and had their replies masked.

A variant of the agent that refuses kernel TLS receiving while bytes are unread avoided the failure and the warning for the OpenSSL-based clients: they fall back to decrypting in user space, the connection works, and the reply is then not masked. A client with no such fallback, the Go test client, fails. The failure can therefore be turned into "works, reply not masked", not into "reply masked". That variant is not in this repository.

### 5. Newer Kernels Refuse the Combination

On every other kernel that was tested, a socket in a socket map cannot switch kernel TLS on at all, and a socket with the TLS layer cannot be put into a socket map. A test program that only puts its own socket into a socket map, with no agent and no eBPF program attached, got "invalid argument" for `TLS_TX` and for `TLS_RX` on 6.1.0-57, 6.12.118, 7.0.0-1021, and 7.3.0-1005. After the socket was taken out of the map, kernel TLS worked.

The reason is one upstream change: mainline commit [`460e6486617c`](https://github.com/torvalds/linux/commit/460e6486617c17dd19abe8f3fc67d9a6fa25f8ca), "tls: reject the combination of TLS and sockmap", committed on June 16, 2026 and first released in 7.2 ([`net/tls/tls_main.c#L646-L655`](https://github.com/torvalds/linux/blob/460e6486617c17dd19abe8f3fc67d9a6fa25f8ca/net/tls/tls_main.c#L646-L655), returning `-EINVAL` when `sk_psock(sk)` is set). Mainline 7.3 carries the same check at `net/tls/tls_main.c` lines 636-644. A second commit in the same series removes the receive-side hook that reply masking under kernel TLS uses.

| Kernel | Upstream base | Has the change |
| :-- | :-- | :-- |
| Workstation, kernel 7.1.6 (Debian 7.1.6-1) | 7.1.6 | no; the upstream 7.1 line never received it |
| Debian 12, 6.1.0-57 | 6.1.192 | yes, backported in 6.1.189 |
| Debian 13, 6.12.118 | 6.12.118 | yes, backported in 6.12.111 |
| Ubuntu 7.0.0-1021 | 7.0.14 | yes, in Ubuntu's kernel; not in upstream 7.0.14 |
| Ubuntu 7.3.0-1005 | 7.3.1 | yes, mainline since 7.2 |

Presence of the change was read from the kernel repositories and the distributions' changelogs, and it matches the measured behavior on each machine. Kernel TLS masking worked on the workstation only because its kernel predates the change.

## Kernel Matrix

The table shows which kernels accept the programs of the guard, as measured with `dlp-agent -verify-only`, which loads the programs, lets the verifier judge them, and exits without attaching:

| Machine | Kernel | Result | Verifier message |
| :-- | :-- | :-- | :-- |
| Debian 12 | 6.1.0-57 | rejected | `call unknown#233685214`: a kernel function the program calls does not exist |
| Debian 13 | 6.12.118 | rejected | `BPF program is too large. Processed 1000001 insn` (small and large builds); `math between map_value pointer and register with unbounded min value is not allowed` (kernel TLS build) |
| Ubuntu 24.04 and 26.04 | 7.0.0-1021 | rejected | `BPF program is too large. Processed 1000001 insn` |
| Workstation; Debian 13 with the 7.1.6-1 cloud kernel | 7.1.6 | loads | |
| Ubuntu 26.10 | 7.3.0-1005 | loads | |

The reason for each result, per program, is listed below:

| Kernel | Main guard program | Reason |
| :-- | :-- | :-- |
| 6.1.0-57 | rejected after 446 instructions | the kernel lacks functions the program calls: `bpf_iter_num_new`, `bpf_iter_num_next`, `bpf_iter_num_destroy`, `bpf_cast_to_kern_ctx` |
| 6.12.118 | rejected at 1,000,001 instructions (small, large); the kernel TLS build after 111,754 | the verifier's instruction limit; for the kernel TLS build a pointer-arithmetic check |
| 7.0.0-1021 | rejected at 1,000,001 instructions (all three builds) | the verifier's instruction limit |
| 7.3.0-1005 | loads: 897,636 instructions (small, large), 882,008 (kernel TLS) | the same counts as on the workstation's 7.1.6 |

The verifier explores at most [1 million instructions](https://docs.kernel.org/bpf/bpf_design_QA.html) per program. Where the guard loads, it uses 897,636 / 1,000,000 = 89.8 percent of that budget, and on 6.12 and 7.0 it exceeds it. The missing functions on 6.1 are [kernel functions (kfuncs)](https://docs.kernel.org/bpf/kfuncs.html), among them the [open-coded iterators](https://docs.kernel.org/bpf/bpf_iterators.html) that the scan loop is written with.

On kernel 7.3.0-1005, the plain HTTP guard was also tested in loopback, with small and large tables, with and without redirect:

| Body | Prompt as the server saw it | Reply as the client read it |
| :-- | :-- | :-- |
| 75 bytes, 3 items | 3 of 3 masked | 3 of 3 masked |
| 64 KiB, 131 items | 131 of 131 masked | 131 of 131 masked |
| 1 MiB, 2,101 items | 2,101 masked (with redirect: 2,100 fully and 1 partly) | 2,101 of 2,101 masked |

Pinning on 7.3 worked as on 7.1.6: masked with the agent running, still masked on a new connection with the agent stopped, taken over after a restart, unguarded after `-unpin`.

## Method of the Virtual-Machine Experiments

The machines were disposable and were created only for the experiment. The kit that drove them is not part of this repository. The method was as follows:

- **Machines:** One Compute Engine virtual machine per distribution image (Debian 12, Debian 13, Ubuntu 24.04, Ubuntu 26.04, Ubuntu 26.10), small shared-core machine type, 10 GB boot disk, Secure Boot on, no external IP address and no service account. Access was through Identity-Aware Proxy (IAP) TCP forwarding only, with one firewall rule for its address range.
- **Nothing Installed:** The machines downloaded nothing. Static binaries were copied in: the agent, a C client linked statically with OpenSSL, and a Go program that serves HTTPS, generates certificates, and acts as a client that switches kernel TLS on by itself after the handshake.
- **Per Machine:** `uname -r`; whether the `tls` module loads; `-verify-only` of every agent build; then one record per connection with the connection result, the items readable and masked on each side, the changes in `/proc/net/tls_stat`, the changes in the agent's counters, and any new kernel warning.
- **Clients and Servers:** OpenSSL and the machine's Python with ordinary TLS and with kernel TLS, versions 1.3 and 1.2; the Go client with kernel TLS; servers in Python and in Go, one of which sends a TLS 1.3 session ticket in its first flight so that bytes are unread when the client switches kernel TLS receiving on.
- **A Machine That Behaves Like the Workstation:** One Debian 13 machine was given Debian's signed 7.1.6-1 cloud kernel, copied in as packages with checksums. Secure Boot stayed on. On it, all agent builds load and a guarded socket can use kernel TLS, which is where finding 4 was measured.
- **Kernel Warnings:** The kernel prints each of these warnings once per boot, so the phases were ordered to make each warning attributable, and one reboot separated two runs. These cases were kept off the workstation.

## Reproducing the Kernel TLS Test on a 7.1 Kernel

The test agent and its client are in the repository: [`demo/06-tls-client.yaml`](../demo/06-tls-client.yaml), [`demo/06-tls-agent.yaml`](../demo/06-tls-agent.yaml), and [`demo/ask-cloud-tls.sh`](../demo/ask-cloud-tls.sh). The script finds the cgroup of the client Pod on the Node and starts the agent for that cgroup only, with `-kernel-tls -kernel-tls-receive=true -port=443`. It requires the lab cluster, the access token of the cloud step, and a kernel without the change of finding 5.

```bash
make cloud-gateway                              # stores the access token in the Secret gemini-token
make kernel-tls-experiment PROJECT=<project id>
make cloud-clean                                # deletes the token and the client pod
kubectl --context kind-edge-dlp -n dlp-system delete pod dlp-agent-tls --ignore-not-found
```

The expected output on kernel 7.1.6, from the stored session log, is four blocks. With kernel TLS, the model's answer does not contain the real address, and the guard reports 1 item masked in what the Pod sent. With ordinary TLS, the answer contains it, and the guard reports 0. For the reply, the Pod reads `****************` with kernel TLS and the address with ordinary TLS.

## Important Considerations

- **The Client Must Switch Kernel TLS On:** The Python client of the test does it with `ssl.OP_ENABLE_KTLS`. An application that does not is not covered.
- **Guard Only Kernel TLS Clients on Such a Port:** On ordinary TLS the send side scans ciphertext and can match by chance.
- **Record Boundaries:** A secret cut by a TLS record boundary is only partly masked on the receive side.
- **`splice()` and Streaming:** Applications that read with `splice()` are not covered, and streamed replies are not covered, as in the main lab.
- **The Kept Receive Side:** A guard kept with `-pin` by an agent that had the receive side on keeps it until the guard is removed.
- **A Second Kernel Warning:** An experimental socket-option program made the workstation kernel print a warning once (`include/linux/sockptr.h:49`). It was reproduced on the virtual machine with the unfixed program and did not appear with the fixed one. That program is not in this repository.

## Coverage Summary

| Traffic | Prompt | Reply (not streamed) | Status |
| :-- | :-- | :-- | :-- |
| Local model, plain HTTP on the Node | masked | masked | supported; measured |
| Cloud model through a Node-local gateway | masked | masked | supported; tested with Gemini, agent unchanged |
| Cloud model directly, client uses kernel TLS | masked | masked | experimental; kernel 7.1.6 only; fails when bytes are unread at the switch |
| Cloud model directly, ordinary TLS | not possible | not possible | measured: the guard sees ciphertext |
| Streamed replies, any path | not applicable | not covered | measured for the guard and for the sidecar as configured |

## Recommendation

For a model outside the Node, use the gateway on the Node: Pods send plain HTTP to a guarded port, and the gateway opens the TLS connection. It covers both directions with the unchanged agent and does not depend on a kernel behavior that upstream has removed.

## Conclusion

Masking under kernel TLS was shown in both directions against a real cloud endpoint, on one kernel. The combination of kernel TLS and socket maps that it depends on is rejected by mainline since 7.2 and by the stable updates of 6.1 and 6.12, so the result does not carry forward. What does carry forward is the reason the main lab is built the way it is: a kernel guard acts on a plain-text hop, and encryption belongs after it.
