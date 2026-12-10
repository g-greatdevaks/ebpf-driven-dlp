# Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs

<div align="center">
  <img src="https://img.shields.io/badge/Linux%20kernel-7.1%2B-blue?logo=linux&logoColor=white" alt="Linux kernel 7.1 or newer" />
  <img src="https://img.shields.io/badge/ebpf--go-v0.22.0-blue" alt="ebpf-go version" />
  <img src="https://img.shields.io/badge/Kubernetes-v1.37.0-blue?logo=kubernetes&logoColor=white" alt="Kubernetes version" />
  <img src="https://img.shields.io/badge/kind-v0.33.0-blue?logo=kubernetes&logoColor=white" alt="kind version" />
  <img src="https://img.shields.io/badge/agentgateway-v1.8.1-blue" alt="agentgateway version" />
  <img src="https://img.shields.io/badge/License-Apache%202.0-green" alt="License" />
</div>

This repository contains the code and lab material for the talk titled "Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs", which got presented at The Linux Foundation's [ONE Summit Japan 2026](https://events.linuxfoundation.org/open-networking-edge-summit-japan/). The talk demonstrates how sensitive data such as card numbers, email addresses, and Application Programming Interface (API) keys can be masked in the prompts and replies of a Large Language Model (LLM) directly inside the Linux kernel using [eBPF](https://ebpf.io/what-is-ebpf/) (extended Berkeley Packet Filter), without modifying the application or the model server.

A small agent (DaemonSet) on each Node loads the eBPF programs into the kernel. The programs inspect what Pods send to an LLM server on the Node and what the server sends back, and overwrite every Personally Identifiable Information (PII) match with asterisks before the bytes leave the sending socket. The repository also includes the benchmarks that compare this kernel guard against the same rules running in a sidecar proxy-based Data Leak Prevention (DLP) functionality implemented using [agentgateway](https://agentgateway.dev/docs/).

**Talk Details**

- **Event:** [ONE Summit Japan](https://events.linuxfoundation.org/open-networking-edge-summit-japan/) (The Linux Foundation), Tokyo, Japan, December 10–11, 2026, #ONESummit
- **Session:** Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs
- **Speakers:** Ayo Salawu and Anmol Krishan Sachdeva

---

## 🎯 Core Objectives

This lab is designed to demonstrate DLP for LLM prompts and replies at the socket layer of the Linux kernel. It also shows, with measurements, where this approach is ahead of the sidecar proxy-based approach and where it is not:

- **Demonstrate the Kernel Mechanism:** Use two eBPF programs, one that enrolls the sockets of a guarded port and one that scans and masks every message those sockets send, without any change to the application or to the model server.
- **Mask Both Directions on the Node:** Mask the prompt before the model receives it and the non-streamed reply before the application receives it.
- **Measure Against a Sidecar:** Compare the latency, processor time, and memory of the kernel guard with the sidecar proxy-based DLP functionality implemented using agentgateway with the same regular expressions, over payloads from 256 bytes to 5 MiB, using a stand-in model as well as real models.
- **Operate the Guard:** Change rules through a Kubernetes ConfigMap within seconds and without a restart, and restart the agent without leaving an unguarded window.
- **State the Limits:** Outline the kernel versions that accept the programs, the behavior with streamed replies and encrypted connections, and the parts that remain experimental.

---

## 📅 Talk Agenda (20 Minutes)

| Time | Slides | Focus |
| :-- | :-- | :-- |
| **00:00 - 01:50** | Slides 1–4 | Cover, speakers, disclaimer, and agenda |
| **01:50 - 03:40** | Slides 5–6 | **01 · Edge LLMs and Problem:** Small Language Model (SLM) and domain-specific traits, bounded context, constrained hardware, and unredacted PII |
| **03:40 - 07:25** | Slides 7–9 | **02 · Sidecar to Sidecarless:** per-Pod sidecar trade-offs, Node-level kernel enforcement, and eBPF (`sockops`/`sk_msg`) design |
| **07:25 - 10:55** | Slide 10 | **Live Demo 1:** local redaction, Gemma 4, 4-path benchmark, and report |
| **10:55 - 13:55** | Slide 11 | **Live Demo 2:** Headlamp live DLP rule add, zero-gap restart, and Gemini gateway |
| **13:55 - 16:55** | Slides 12–13 | **04 · Results and Summary:** latency/CPU/RAM benchmarks and sidecar vs. sidecarless summary |
| **16:55 - 18:40** | Slide 14 | **05 · Takeaways and Limitations:** where each approach wins, and kernel and transport limits |
| **18:40 - 20:00** | Slides 15–17 | Closing, questions, and Appendix (CPU/RAM, methodology, and stack) |

---

## 📖 Tech Stack Primer

This section outlines the building blocks used in this lab for readers of all experience levels:

### 🐝 eBPF Socket Programs and Socket Maps

[eBPF](https://ebpf.io/what-is-ebpf/) allows a program to run inside the Linux kernel after the kernel's [verifier](https://docs.kernel.org/bpf/verifier.html) has checked every path through it. The DLP guard relies on three kernel features, all documented in the kernel's page on [socket maps](https://docs.kernel.org/bpf/map_sockmap.html):

- **Socket Map (`BPF_MAP_TYPE_SOCKHASH`):** Holds references to sockets inside the kernel. A program attached to the map is inherited by every socket that is added to it.
- **`sockops` Program:** Attaches to a control group (cgroup) and gets called by the kernel on the TCP events of the sockets in it. The guard's `enroll_sockets` program reacts to the "connection established" event on both the connecting side and the accepting side, and adds the socket to the socket map when its local or remote TCP port is the guarded port.
- **`sk_msg` Program:** Runs on every `sendmsg()` call of a socket in the map. It sees the bytes, can change them, and returns a verdict. The guard's `guard_prompt` program walks the bytes through lookup tables, overwrites every match with `*` characters of the same length, and passes the message on. Helpers named on the same page do the rest: `bpf_msg_apply_bytes()` limits a verdict to the bytes that were scanned, `bpf_msg_pull_data()` makes more of a message readable, and `bpf_msg_redirect_hash()` hands a message to another socket in the map.

The [libbpf program type table](https://docs.kernel.org/bpf/libbpf/program_types.html) lists the section names `sockops`, `sk_msg`, and `sk_skb/stream_verdict` that appear in [`agent/dlp.c`](agent/dlp.c). The agent that loads the programs is written in Go with [ebpf-go](https://ebpf-go.dev/guides/getting-started/), and its `bpf2go` tool compiles the C file and generates the Go bindings.

> [!NOTE]
> **Rules as Tables:** The kernel program does not contain a regular expression engine. The agent compiles the rules into state machines ([`agent/compile.go`](agent/compile.go)), and the kernel program performs table lookups per byte. Two layouts are available: **small tables** (2,048 states per table, 3.0 MiB of kernel maps for the measured rule set) and one **large table** (8,192 states, 9.1 MiB, fewer lookups per byte).

### 🧩 Sidecar

A [sidecar container](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/) is a secondary container that runs in the same Pod as the application container and adds a service such as logging or security without changes to the application. A sidecar that inspects prompts acts as a proxy: the application connects to the proxy, and the proxy opens a second connection to the model. As a result, every Pod that needs inspection carries its own proxy process.

### 🚪 agentgateway

[agentgateway](https://agentgateway.dev/docs/) is an open-source proxy for LLM, Model Context Protocol (MCP), and agent-to-agent traffic. In this lab, it runs in standalone mode as a sidecar in the model's Pod, with [regular-expression guardrails](https://agentgateway.dev/docs/standalone/latest/llm/prompt-guards/regex/) that mask matches in requests and in replies ([`demo/bench/agentgateway-config.yaml`](demo/bench/agentgateway-config.yaml)). It serves as the baseline against which the kernel guard is measured.

### 🧱 kind, Ollama, and Headlamp

- **[kind](https://kind.sigs.k8s.io/):** Runs Kubernetes clusters whose Nodes are Docker containers. [Every container on a machine shares that machine's kernel](https://docs.docker.com/get-started/docker-concepts/the-basics/what-is-a-container/), so the eBPF programs loaded from a kind Node are loaded into the kernel of the host.
- **[Ollama](https://docs.ollama.com/api/openai-compatibility):** Serves the real models of the lab, [Gemma 4](https://ollama.com/library/gemma4) (`gemma4:e2b`) and [SmolLM2](https://ollama.com/library/smollm2) (`smollm2:1.7b`), over plain HTTP, including an OpenAI-compatible endpoint.
- **[Headlamp](https://headlamp.dev/):** Provides a Kubernetes web User Interface (UI). The lab uses it to show and edit the DLP rules.

---

## ⚖️ Sidecar Inspection vs. Kernel Inspection

### Inspection in a Sidecar

A sidecar proxy understands the protocol that the application and the model server use to talk to each other. In this lab, that protocol is the LLM API carried over HTTP, with the prompt and the reply as text inside a JSON body. The proxy parses every HTTP request, applies its guardrails to the prompt text in the request and to the reply text in the response, and can reject a request with an error message that explains the reason. While this provides protocol awareness, it requires one additional process and one additional connection in every Pod. In the measurements below, the sidecar adds 1.1 to 2.2 ms to a small request and holds 47 MiB of memory in every Pod it runs in.

### Inspection in the Kernel

The kernel guard runs once per Node, inside the `send()` call of whichever process sends the data. Unlike a sidecar, it has no knowledge of HTTP or JSON and only sees a stream of bytes on a guarded TCP port. In the measurements below, it adds no latency for payloads up to 16 KiB with few sensitive items, and it adds no memory to the Pods.

### The Risk: What a Byte-Level Guard Cannot See

A guard at the socket layer can only act on the bytes that the kernel can read in order. This leads to three consequences that shape the lab, each of which is measured rather than assumed:

- **Streaming:** A reply streamed token by token never has a secret contiguous on the wire, so neither guard, as configured, masks it.
- **Encryption:** A Pod that encrypts in user space hands ciphertext to the kernel. The lab therefore sends plain HTTP on the Node, and reaches a cloud model through a Node-local gateway that performs the encryption after the guard.
- **Kernel Version:** The kernel's verifier checks an eBPF program before running it and rejects any program that needs more than 1 million instructions to check. The guard needs about 90 percent of that limit on kernels `7.1.6` and `7.3.0`. As tested for this lab, it exceeds the limit on `7.0.0` and `6.12.118`, and it is rejected on `6.1.0` because that kernel lacks functions that the program calls.

---

## 📐 Architectural Topology

### 1. Prompt Path

This diagram illustrates the path of a prompt. The application and the model server run in Pods on the same Node. Both ends of a connection to the guarded port are enrolled, and the guard runs on the sender's side of each message.

```mermaid
flowchart LR
    subgraph node["Worker Node (kernel shared with the host)"]
        subgraph app["Pod: application"]
            A["send(prompt)"]
        end
        subgraph kernel["Linux kernel"]
            E["enroll_sockets (sockops)<br/>adds sockets of port 8080<br/>to the socket map"]
            G["guard_prompt (sk_msg)<br/>table lookup per byte,<br/>matches overwritten with *"]
        end
        subgraph model["Pod: model server, port 8080"]
            M["recv(prompt)"]
        end
    end
    A -->|"card 4111 1111 1111 1111"| G
    E -.->|"enrolls both ends<br/>at connect and accept"| G
    G -->|"card *******************"| M
```

### 2. Reply Path

This diagram illustrates the path of a reply. The socket of the model server is enrolled as well, so the same program runs when the model server sends its reply. With `-redirect=true`, as deployed, a message between two enrolled sockets on the Node is placed directly on the receive queue of the peer socket.

```mermaid
sequenceDiagram
    participant A as Application Pod
    participant K as Kernel (guard_prompt)
    participant M as Model server Pod (port 8080)
    A->>K: send(prompt with an email address)
    K->>M: prompt with asterisks
    Note over M: The model never sees the address
    M->>K: send(reply that contains an address)
    K->>A: reply with asterisks
    Note over A: Holds for replies sent in one piece,<br/>not for streamed replies
```

### 3. Rule Path

This diagram illustrates how a rule change reaches the kernel. Rules are regular expressions stored in the ConfigMap `dlp-system/dlp-rules`. The agent watches that one object through the Kubernetes API, compiles a changed rule set into new tables, writes them into the slot that the kernel is not using, and then publishes the new version number. A rule set that does not compile is rejected, and the loaded rules remain in effect.

```mermaid
flowchart LR
    H["Headlamp or kubectl<br/>(account rules-editor)"] -->|"edit"| CM["ConfigMap dlp-rules"]
    CM -->|"API watch"| AG["dlp-agent<br/>compiles expressions<br/>into state machines"]
    AG -->|"write tables to the unused slot"| R["map: rules (2 slots)"]
    AG -->|"publish version"| C["map: config"]
    R --> G["guard_prompt"]
    C --> G
```

### 4. Pinning: The Guard Outlives the Agent

This diagram illustrates how the guard survives a restart of the agent. With `-pin`, the agent keeps the maps and the attachment of `enroll_sockets` under a directory on the Node's BPF file system ([pinning](https://ebpf-go.dev/concepts/object-lifecycle/)). When the agent stops, the guard stays attached, and connections opened in the meantime are still enrolled and masked. The next agent then takes over the kept guard.

```mermaid
flowchart LR
    subgraph bpffs["BPF file system on the Node: /sys/fs/bpf/dlp-8080"]
        P["maps: sock_hash, config, stats,<br/>rules, rule_hits, conn_states<br/>link: enroll_link"]
    end
    A1["Agent, before restart"] -->|"creates and pins"| P
    P -->|"guard stays attached<br/>while no agent runs"| K["Kernel: enroll_sockets, guard_prompt"]
    A2["Agent, after restart"] -->|"takes over,<br/>swaps in its programs"| P
    U["-unpin, or unmounting<br/>the BPF file system"] -.->|"removes"| P
```

---

## 🛠️ Prerequisites, Version Matrix, and Setup Paths

This section details the system requirements, the version matrix, and the setup paths.

### 💻 Operating System Support

The guard is kernel code. Whether the lab runs is therefore decided by the kernel that the containers run on, and not by the tools around it.

| Host | Status | Reason |
| :-- | :-- | :-- |
| **Linux, x86-64, kernel 7.1 or newer** | Supported and tested | The whole lab ran on a workstation with kernel 7.1.6. The programs also load on 7.3.0, where masking of plain HTTP and pinning were tested in loopback. |
| **Linux, kernel 7.0 or older** | Not supported | The verifier rejected the programs on 7.0.0, 6.12.118, and 6.1.0. Refer to the [kernel matrix](#-kernel-matrix). |
| **Linux on other architectures** | Not tested | The builder image installs `linux-headers-amd64`, and nothing was built or measured on ARM. |
| **macOS** | Not supported, not tested | Docker Desktop runs containers in a [Linux virtual machine](https://docs.docker.com/desktop/features/vmm/) with a kernel of its own. The guard would have to load into that kernel, at version 7.1 or newer. This setup has not been tested. |
| **Windows, including Windows Subsystem for Linux (WSL) 2** | Not supported, not tested | [WSL 2](https://learn.microsoft.com/en-us/windows/wsl/about) runs a Linux kernel built by Microsoft inside a utility virtual machine. The same condition applies. This setup has not been tested. |

The `make preflight` target checks the kernel version and stops with a message when the kernel is older than 7.1.

> [!IMPORTANT]
> **A Container Does Not Change the Kernel:** kind Nodes and dev containers are containers, and they share the kernel of the host. On a host with a kernel older than 7.1, the agent cannot load its eBPF programs, so it exits at start and prints the rejection message of the verifier. This was observed by running the agent binary directly on the virtual machines listed in the [kernel matrix](#-kernel-matrix). Running the full lab in a kind cluster on such a host was not tested.

### 🚀 Setup Path Options

The lab environment can be bootstrapped using one of two methods:

#### Path A: Dev Container on a Linux Host

This path runs the tools (kind, kubectl, Python, pre-commit, and the Runme extension) inside a container defined in [`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json), with its own Docker daemon. The host still requires Linux with kernel 7.1 or newer.

- **Requirements:** Docker Engine running on a Linux host, and VS Code with the [Dev Containers extension](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers) installed.
- **Status:** This path has not been tested end to end. The lab was verified on a local Linux workstation (Path B).
- **Instructions:**

1. Open the repository folder in VS Code.
2. Open the Command Palette and execute `Dev Containers: Reopen in Container`. The container runs `make preflight` once it is created and prints the result of the kernel check.
3. Run `make bootstrap`, and then proceed to the **Runme Extension Setup and Execution** section.

#### Path B: Local Linux Workstation

This path uses the tools installed directly on the host. Every measurement in this repository was taken on this path.

- **Requirements:** The tools listed in the version matrix below. The Go toolchain, clang, and the kernel headers are not needed on the host, because the agent is built inside the builder image.

### 📋 Tool Version Matrix

The table lists the versions that the lab was run with. Where a version is pinned in a file, that file is named. Older versions of the tools have not been tested. The kernel is the only component with a known minimum version.

| Tool or resource | Version used | Pinned in | Purpose |
| :-- | :-- | :-- | :-- |
| **Linux kernel** | `7.1.6` (minimum `7.1`) | host | Runs the eBPF programs |
| **Docker Engine** | `29.8.0` | host | Runs the kind Nodes and the builder image |
| **kind** | `v0.33.0` | host | Local cluster, whose default Node image provides Kubernetes `v1.37.0` |
| **kubectl** | `v1.37.2` | host | Kubernetes command-line client |
| **Kubernetes** | `v1.37.0`, containerd `2.3.4` | kind Node image | Cluster the lab runs in |
| **Python** | `3.13` on the host, `3.12` in Pods | host, and `python:3.12-slim` in the manifests | Benchmark drivers, report, and stand-in model |
| **Go** | `1.27.4` | [`agent/go.mod`](agent/go.mod), [`build/Dockerfile.builder`](build/Dockerfile.builder) | Language of the agent, used inside the builder image only |
| **clang** | `19.1.7` | builder image (Debian 13) | Compiles `agent/dlp.c` to eBPF |
| **ebpf-go** (`github.com/cilium/ebpf`) | `v0.22.0` | [`agent/go.mod`](agent/go.mod) | Loads, attaches, and pins the programs, and provides `bpf2go` |
| **bpftool** | `v7.5.0` | builder image | Reads kernel map sizes in the benchmarks, and counts programs in the reset |
| **agentgateway** | `v1.8.1` | [`demo/03-bench.yaml`](demo/03-bench.yaml) | Sidecar baseline |
| **Ollama** | `0.40.21` | [`demo/02-model.yaml`](demo/02-model.yaml) | Model server for `gemma4:e2b` and `smollm2:1.7b` |
| **Headlamp** | `v0.46.0` | [`deploy/headlamp.yaml`](deploy/headlamp.yaml) | Web UI for the rules |
| **Google Cloud CLI** | `594.0.1` | host, optional | Access token for the cloud model step |
| **VS Code with Runme** | not pinned | optional | Runs [`workshop.md`](workshop.md) as a notebook |
| **pre-commit** | not pinned, with hook versions in [`.pre-commit-config.yaml`](.pre-commit-config.yaml) | optional | Local checks before a commit |

### 🔗 Dependency Tree

This section outlines how the components of the lab depend on each other:

- **Linux Kernel 7.1 or Newer:** Required by everything else in the lab. The kernel version decides whether the verifier accepts the guard.
- **Docker Engine:** Required by kind and by the builder image. The Ollama image alone is 5.14 GB, and the model store is a 10 GiB volume.
- **kind Cluster `edge-dlp`:** Depends on Docker Engine. The cluster consists of one control-plane Node and one worker Node labeled `tier=edge`, and every lab Pod runs on the worker Node.
- **Builder Image `edge-dlp-builder:dev`:** Depends on Docker Engine. It is required to build the agent binary and the agent image.
- **BPF File System on the Worker Node:** Required for pinning. It is mounted once by `make bpffs`. Without it, the agent runs unpinned and says so in its log.
- **Agents `dlp-agent` and `dlp-agent-large`:** Depend on the agent image, the rules ConfigMap, and the BPF file system. Every guarded demo requires them.
- **Demo Pods:** Depend on the cluster. The `bench-model` and `bench-llm` Pods read their code from the ConfigMap `bench-code`.

### 💻 Local Workstation Installation (Linux)

Install Docker Engine by following the [official Docker instructions](https://docs.docker.com/engine/install/). kind and kubectl are single binaries, and they can be installed as described on their official pages ([kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation), [kubectl](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/)):

```bash
# kind v0.33.0
curl -Lo ./kind https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64
chmod +x ./kind
sudo mv ./kind /usr/local/bin/kind

# kubectl v1.37.2
curl -LO "https://dl.k8s.io/release/v1.37.2/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl

# Check the host
make preflight
```

### 📓 Runme Extension Setup and Execution

VS Code opens standard Markdown (`.md`) files as plain text. To run [`workshop.md`](workshop.md) in interactive notebook mode with [Runme](https://docs.runme.dev/):

1. Install the extension by running `code --install-extension stateful.runme`.
2. Open the repository folder in VS Code and open **`workshop.md`**.
3. Right-click the file in the explorer and select **"Open With..."** -> **"Runme Markdown Notebook"**.
4. Execute the cells sequentially from top to bottom by clicking the **"Run"** icon of each cell. Every cell has a name and calls one Makefile target or one script, so the same step can also be pasted into a terminal.

---

## 📂 Repository Layout and File Mapping

This repository is structured as a self-contained lab environment. The role of each core directory and file is outlined below:

- **[`agent/`](agent/)**: Contains the Node agent and the kernel programs:

   - [`dlp.c`](agent/dlp.c): Holds the eBPF programs: `enroll_sockets` (sockops), `guard_prompt` (sk_msg), and, in the kernel Transport Layer Security (TLS) build only, `guard_reply`, and `scan_reply` (sk_skb stream verdict).
   - [`gen.go`](agent/gen.go): Holds the `go generate` directives that compile `dlp.c` three times with bpf2go: small tables, large table (`-DLARGE_TABLES`), and kernel TLS (`-DKERNEL_TLS`).
   - [`main.go`](agent/main.go): Implements the agent: flags, loading and verifying, attaching, pinning and take-over, rule loading, counters, readiness probe, and metrics endpoint.
   - [`compile.go`](agent/compile.go): Implements the rule compiler, which turns regular expressions into state-machine tables.
   - [`simulate.go`](agent/simulate.go): Provides a Go twin of the kernel's matching logic, which the tests use.
   - [`compile_test.go`](agent/compile_test.go): Holds the unit tests of the compiler and the twin. The tests load nothing into a kernel.
   - [`kube.go`](agent/kube.go): Reads and watches the rules ConfigMap through the Kubernetes API with the Pod's service account.
   - [`go.mod`](agent/go.mod) / [`go.sum`](agent/go.sum): Go module definition and checksums.

- **[`build/`](build/)**: Contains the image definitions:

   - [`Dockerfile.builder`](build/Dockerfile.builder): Toolchain image with Go, clang, LLVM, libbpf headers, kernel headers, and bpftool.
   - [`Dockerfile.agent`](build/Dockerfile.agent): Runtime image with the static agent binary on an empty base.

- **[`cluster/kind-config.yaml`](cluster/kind-config.yaml)**: Defines the kind cluster `edge-dlp` with one control-plane Node and one worker Node labeled `tier=edge`.

- **[`deploy/`](deploy/)**: Contains what runs on the Node:

   - [`agent-daemonset.yaml`](deploy/agent-daemonset.yaml): Defines the namespace `dlp-system`, the agent's service account and its read-only role on one ConfigMap, and two DaemonSets: `dlp-agent` (small tables, port 8080) and `dlp-agent-large` (large table, port 8081).
   - [`dlp-rules.yaml`](deploy/dlp-rules.yaml): Defines the rules ConfigMap with six rules: `CreditCard`, `Email`, `GoogleApiKey`, `PhoneNumber`, `PrivateKey`, and `Ssn`.
   - [`headlamp.yaml`](deploy/headlamp.yaml): Deploys Headlamp and the account `rules-editor`, which may read the cluster and change the rules ConfigMap only.

- **[`demo/`](demo/)**: Houses the demo Pods, the demo scripts, and the benchmarks:

   - [`01-baseline.yaml`](demo/01-baseline.yaml): Defines the namespace `dlp-demo`, the `sender` Pod, and the `receiver` Pod, which is an echo server on port 8080.
   - [`02-model.yaml`](demo/02-model.yaml): Defines the `model` Pod, which runs Ollama on port 8080 with a 10 GiB model store.
   - [`03-bench.yaml`](demo/03-bench.yaml): Defines the `bench-model` Pod, which runs the stand-in model on ports 9000, 8080, and 8081, the agentgateway sidecar on port 3000, and the processor-time reporter on port 9900.
   - [`04-bench-models.yaml`](demo/04-bench-models.yaml): Defines the `bench-llm` Pod, which runs three Ollama servers on the same three ports, the agentgateway sidecar, and the reporter.
   - [`05-cloud-gateway.yaml`](demo/05-cloud-gateway.yaml): Defines the `cloud-gateway` Pod, which accepts plain HTTP on port 8080 and sends HTTPS to the cloud model.
   - [`06-tls-client.yaml`](demo/06-tls-client.yaml) / [`06-tls-agent.yaml`](demo/06-tls-agent.yaml): Experimental. Define the client Pod and the third agent of the kernel TLS test.
   - [`send-prompt.sh`](demo/send-prompt.sh): Sends one prompt with a card number from `sender` to `receiver`.
   - [`send-pii.sh`](demo/send-pii.sh): Sends one prompt with five kinds of sensitive data.
   - [`ask-model.sh`](demo/ask-model.sh): Asks Gemma, through the guarded port, to repeat a message that contains a card number.
   - [`check-rule.sh`](demo/check-rule.sh): Sends a text over the unguarded port and both guarded ports, and prints what the stand-in model received, followed by the rules that each agent has loaded.
   - [`time-rule-reload.sh`](demo/time-rule-reload.sh): Adds and removes a rule, and times how long the agent takes to load each change.
   - [`test-restart.sh`](demo/test-restart.sh): Sends requests for 40 seconds, restarts an agent after 5 seconds, and counts the requests that arrived with readable sensitive data.
   - [`bench-all.sh`](demo/bench-all.sh): Runs the comparison benchmark with the stand-in model and stores the run under `results/`. The arguments are the number of rounds and, optionally, `quick` or `demo`.
   - [`bench-compare.sh`](demo/bench-compare.sh): Starts the benchmark client in the `sender` Pod. It is called by `bench-all.sh`.
   - [`bench-models.sh`](demo/bench-models.sh): Runs the same four paths with real models, and downloads a missing model into the model store.
   - [`bench-suite.sh`](demo/bench-suite.sh): Runs both benchmarks into one folder with its own report.
   - [`sample-usage.sh`](demo/sample-usage.sh): Records memory and processor time during a benchmark by reading `/proc` and cgroup files in the Node.
   - [`report.py`](demo/report.py): Turns the stored runs into one self-contained HTML file with charts.
   - [`bench-latency.sh`](demo/bench-latency.sh): An earlier single-path latency test against the echo receiver. No Makefile target uses it.
   - [`ask-cloud.sh`](demo/ask-cloud.sh): Sends two prompts to Gemini through the cloud gateway and prints what the gateway received.
   - [`refresh-gemini-token.sh`](demo/refresh-gemini-token.sh): Refreshes the short-lived Google Cloud access token in the `gemini-token` Secret and recreates `cloud-gateway` so that the updated mount takes effect immediately.
   - [`ask-cloud-tls.sh`](demo/ask-cloud-tls.sh): Experimental. Runs the kernel TLS test against the cloud model.
   - [`bench/mock_model.py`](demo/bench/mock_model.py): Stand-in model server that sends replies of a chosen size and share of sensitive data.
   - [`bench/bench_compare.py`](demo/bench/bench_compare.py) / [`bench/bench_models.py`](demo/bench/bench_models.py): Benchmark clients for the stand-in model and for the real models.
   - [`bench/usage_server.py`](demo/bench/usage_server.py): Reports the processor time of every process in a Pod.
   - [`bench/store_results.py`](demo/bench/store_results.py): Writes the CSV files of a run.
   - [`bench/cloud_gateway.py`](demo/bench/cloud_gateway.py): Implements the Node-local gateway, which forwards every POST over HTTPS and adds the access token.
   - [`bench/agentgateway-config.yaml`](demo/bench/agentgateway-config.yaml) / [`bench/agentgateway-llm-config.yaml`](demo/bench/agentgateway-llm-config.yaml): Sidecar configuration for the stand-in model and for the real models.

- **[`scripts/`](scripts/)**: Contains the wrappers that turn every step of the playbook into one command:

   - [`lib.sh`](scripts/lib.sh): Shared settings and checks, including the kernel version check.
   - [`preflight.sh`](scripts/preflight.sh): Checks the kernel, the architecture, and the tools.
   - [`create-cluster.sh`](scripts/create-cluster.sh): Creates the kind cluster if it does not exist.
   - [`build-agent.sh`](scripts/build-agent.sh): Builds the builder image and the agent binary.
   - [`build-images.sh`](scripts/build-images.sh): Builds the agent image, tags it with every agent tag that the manifests name, and loads it into the worker Node.
   - [`mount-bpffs.sh`](scripts/mount-bpffs.sh): Mounts the BPF file system in the worker Node, once.
   - [`deploy-guard.sh`](scripts/deploy-guard.sh): Applies the rules and the agents, and waits until the guard is attached.
   - [`deploy-demo.sh`](scripts/deploy-demo.sh): Deploys `sender`, `receiver`, and `bench-model`.
   - [`deploy-models.sh`](scripts/deploy-models.sh): Deploys `model` and `bench-llm`, and downloads `gemma4:e2b`.
   - [`deploy-rules-ui.sh`](scripts/deploy-rules-ui.sh): Deploys Headlamp and the account `rules-editor`.
   - [`deploy-cloud-gateway.sh`](scripts/deploy-cloud-gateway.sh): Stores an access token in a Secret and deploys the cloud gateway.
   - [`reset-guard.sh`](scripts/reset-guard.sh): Removes the kept guard from the kernel. With the `deploy` argument, it also deploys the agents again.
   - [`lint.sh`](scripts/lint.sh): Runs syntax checks for shell, Python, JSON, and YAML.

- **[`results/`](results/)**: Contains the stored measurements:

   - [`report.html`](results/report.html): Shows charts over the benchmark runs of December 6, 2026, as a single file with no external resources. To view it, download it and open it in a browser.
   - [`20261206T110741Z-compare/`](results/20261206T110741Z-compare/): Holds the stand-in model run quoted below: `run.txt` (console output), `meta.json` (images, settings, and rules), `cases.csv`, `windows.csv`, `samples.raw`, `samples.csv`, `pods.csv`, and `memory`.
   - [`20261206T111811Z-models/`](results/20261206T111811Z-models/): Holds the real-model run quoted below: `run.txt`, `meta.json`, `models.csv`, `samples.raw`, `samples.csv`, and `pods.csv`.

- **[`docs/kernel-tls-experiment.md`](docs/kernel-tls-experiment.md)**: Experimental appendix that covers masking under kernel TLS, and the kernel matrix with the virtual-machine method.
- **[`slides/`](slides/)**: Contains the sources of the talk deck and a local runner for its demo commands. [`slides/README.md`](slides/README.md) describes how the deck is built, served, and opened.
- **[`setup.sh`](setup.sh)**: Bootstrap script. Automates the cluster, the agent build, the images, the guard, the demo Pods, and Headlamp.
- **[`cleanup.sh`](cleanup.sh)**: Removes the guard from the kernel and deletes the cluster.
- **[`Makefile`](Makefile)**: Task runner. The `make help` target lists every target.
- **[`workshop.md`](workshop.md)**: The interactive lab playbook designed for Runme.
- **[`CONTRIBUTING.md`](CONTRIBUTING.md)**: Guidelines explaining how to report issues and propose changes, along with the local check commands.
- **[`LICENSE`](LICENSE)**: Apache License 2.0.
- **[`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json)**: Dev container with Docker, kind, kubectl, Python, pre-commit, and the Runme extension.
- **[`.pre-commit-config.yaml`](.pre-commit-config.yaml)** / **[`.secrets.baseline`](.secrets.baseline)**: Pre-commit hooks, and the list of synthetic test values that the secret scanner would otherwise report.
- **[`.editorconfig`](.editorconfig)** / **[`.gitignore`](.gitignore)** / **[`.dockerignore`](.dockerignore)**: Whitespace rules, files kept out of git, and files kept out of the image build context.

---

## 🔌 Local Traffic Layout: Ports and Paths

The guard decides which traffic to inspect by TCP port. The lab therefore gives every path its own port on the same Pod:

| Port | Reached through | Inspected by |
| :-- | :-- | :-- |
| `9000` | direct | nothing |
| `8080` | direct | kernel guard, small tables (`dlp-agent`) |
| `8081` | direct | kernel guard, one large table (`dlp-agent-large`) |
| `3000` | agentgateway sidecar, which forwards to port 9000 | sidecar guardrails |

The two agents on one Node exist only to compare the two table layouts side by side. A deployment outside the lab runs one agent per Node. All traffic in the lab is plain HTTP between Pod addresses on the worker Node, which is the case that the guard is built for.

---

## 🚀 Interactive Execution Playbook

### 1. Bootstrap the Environment

Initialize the local kind cluster and deploy the guard, the demo Pods, and Headlamp by running the setup script:

```bash
./setup.sh
```

The script checks the host, creates the kind cluster, builds the agent in the builder image, loads the agent image into the worker Node, mounts the BPF file system once, and deploys the rules, both agents, the demo Pods, and Headlamp. It can be run again at any time. The same steps are also available one by one: `make preflight`, `make cluster`, `make build`, `make images`, `make bpffs`, `make deploy`, `make demo-pods`, `make rules-ui`.

The image tags in the manifests (`edge-dlp-agent:0.13`, and `0.14` for the experimental kernel TLS agent) are labels of local builds, and no registry holds them. The `make images` target builds the current source once and gives it every tag that the manifests name. A tag that already exists on the host is kept. Running `make images REBUILD=1` replaces it, and the agents use the new image after their next restart.

The real models are deployed in a separate step, because the Ollama image and the models are several gigabytes in size:

```bash
make models
```

### 2. Run the Lab

Open [workshop.md](workshop.md) using VS Code and the **Runme** extension, or run the targets in a terminal. Execute the commands sequentially to run through:

- **Masking on the Node:** Run `make demo` to send a card number, followed by a prompt with five kinds of sensitive data, and print what came back. Run `make ask-model` to ask Gemma to repeat a message that contains a card number.
- **Rules Without a Restart:** Refer to step 3.
- **Restart Under Load:** Run `make restart-test` to restart each agent while requests are being sent, and to report how many requests arrived with readable sensitive data.
- **Cloud Model (Optional):** Refer to step 5.
- **Kernel TLS (Experimental):** Refer to [docs/kernel-tls-experiment.md](docs/kernel-tls-experiment.md).

### 3. Rules: Show, Edit, and Verify

The rule set exists in three states, and the steps below keep them apart:

| State | Rules | Origin |
| :-- | :-- | :-- |
| The file [`deploy/dlp-rules.yaml`](deploy/dlp-rules.yaml) | six: `CreditCard`, `Email`, `GoogleApiKey`, `PhoneNumber`, `PrivateKey`, and `Ssn` | applied by `make deploy` |
| The measured runs | seven: the six and `EmployeeId` = `EMP-[0-9]{6}` | added in Headlamp, and recorded in the `meta.json` of each run |
| The live demonstration | one more: `OrderId` = `ORD-[0-9]{8}`, the eighth rule on the cluster of the measured runs | added in Headlamp during the demonstration |

**a. Show the Rules:** Print the rules that the guard reads:

```bash
make show-rules
# the same as:
kubectl --context kind-edge-dlp get configmap dlp-rules -n dlp-system -o 'jsonpath={.data}'
```

**b. Compare the Output:** Compare the output with the table above. A freshly bootstrapped cluster shows the six rules of the file.

**c. Ensure That `OrderId` Is Absent:** If an earlier session left the `OrderId` rule behind, remove the key `OrderId` in the Headlamp editor of the ConfigMap (Headlamp is opened as described in step e) and save. Alternatively, the key can be removed from the command line. This form follows the pattern that [`demo/time-rule-reload.sh`](demo/time-rule-reload.sh) uses for its own probe rule, and it has not been tested in this lab:

```bash
kubectl --context kind-edge-dlp -n dlp-system patch configmap dlp-rules --type json -p '[{"op":"remove","path":"/data/OrderId"}]'
```

**d. Check Before the Edit:** Send a text that contains a card number and an order number:

```bash
./demo/check-rule.sh 'card 4111 1111 1111 1111 and order ORD-12345678'
```

The card number is masked on both guarded ports, while the order number is readable on all three ports.

**e. Add the Rule in Headlamp:** Create a login token and forward the Headlamp port:

```bash
make rules-ui-token     # kubectl --context kind-edge-dlp -n dlp-system create token rules-editor --duration=8h
make rules-ui-forward   # kubectl --context kind-edge-dlp -n headlamp port-forward svc/headlamp 4466:80
```

Open `http://localhost:4466`, log in with the token, open the ConfigMap `dlp-rules` in the namespace `dlp-system`, add the key `OrderId` with the value `ORD-[0-9]{8}`, and save.

**f. Check After the Edit:** Run the same command as in step d. The order number is now masked on both guarded ports and remains readable on the unguarded port. As measured during lab runs, both agents loaded 8 rules without a restart. The small tables were compiled in 1.4 s, and the large table was compiled in 6.5 s.

**g. Return to the State of the File:** Remove, by hand in the Headlamp editor, the keys that the file does not contain, which are `EmployeeId` and `OrderId`.

> [!NOTE]
> **Unequal Rule Sets:** The sidecar configuration contains neither `EmployeeId` nor `OrderId`. A benchmark that runs after a rule edit therefore compares a guard with more rules against a sidecar with fewer rules. To time a rule change without the browser, run `make rule-reload`, which adds and removes a probe rule with `kubectl patch`.

### 4. Benchmarks and Report

Run the benchmarks and rebuild the report using the following targets:

```bash
make bench-demo      # four cases, one round, about a minute
make bench           # every case with the stand-in model, 3 rounds
make bench-models    # Gemma and SmolLM2 behind the same four paths
make suite           # both, into one results folder with its own report
make report          # rebuild results/report.html over all runs
```

Every run is stored under `results/` in a folder named after its start time. New runs are ignored by `git`, and only the two runs quoted in this document are part of the repository.

### 5. Cloud Model through a Node-Local Gateway (Optional)

This step requires a Google Cloud project with access to Gemini, and the [Google Cloud CLI](https://cloud.google.com/sdk/gcloud/reference/auth/print-access-token) signed in. The step stores a short-lived access token as a Kubernetes Secret named `gemini-token` in the namespace `dlp-demo`. The token is never printed.

```bash
make cloud-gateway
make ask-cloud PROJECT=<project id>
# If the short-lived OAuth token expires (HTTP 401):
make refresh-cloud-token
make cloud-clean
```

The `make cloud-clean` target deletes the Secret and the Pods that mount it. It should be run at the end of every session.

### 6. Static Checks (Optional)

The repository contains tasks to run syntax checks and pre-commit hooks:

```bash
make lint               # bash -n, Python syntax, JSON and YAML parsing; no cluster needed
make pre-commit-install # install the git hooks
make run-pre-commit     # run every hook on all files
```

### 7. Teardown the Lab

Remove the guard from the kernel and delete the kind cluster by running:

```bash
make teardown
```

The target runs `cleanup.sh`, which stops the agents, removes the kept guard from the kernel, prints how many guard programs are left (0 is expected), and deletes the kind cluster. The Docker images remain on the host.

---

## 📊 Measured Results

This section details the measurements taken with this lab, along with the method that was used to take them.

**Method Note:** All measurements were taken on one workstation with 16 processors (x86-64) and kernel 7.1.6, in a kind cluster, with other work running on the machine. The absolute times move between runs. The paths are therefore compared inside one run, where they take turns in every round. The kernel setting [`net.core.bpf_jit_harden`](https://docs.kernel.org/admin-guide/sysctl/net.html) was 2 and was not changed. The kernel's [run-time statistics for eBPF programs](https://docs.kernel.org/admin-guide/sysctl/kernel.html) were enabled, which, according to the kernel documentation, causes "a slight reduction in performance on each program run". The numbers of the guard include that cost.

The guard had seven rules in these runs: the six rules of [`deploy/dlp-rules.yaml`](deploy/dlp-rules.yaml) and `EmployeeId`, which was added in Headlamp as part of the walkthrough. The sidecar had the same six expressions without `EmployeeId`. The stored runs are [`results/20261206T110741Z-compare`](results/20261206T110741Z-compare/) (stand-in model, agent image 0.10) and [`results/20261206T111811Z-models`](results/20261206T111811Z-models/) (real models), and each `meta.json` records the rule set. In those two files and in the report, the kernel is given by its public version, `7.1.6 (Debian 7.1.6-1)`, in place of the release string of the workstation's own kernel package. The runs are shown as charts in [`results/report.html`](results/report.html).

### Masking

Every guarded path left 0 sensitive items readable in all 36 cases, both in the prompt as the model saw it and in the reply as the client saw it.

### Small Payloads, Three Sensitive Items on Each Side

The latency is the median that a path adds over the direct path. The processor time is that of the client, model, and sidecar processes per request, minus the same on the direct path. The part spent inside the guard's eBPF program is given in brackets. All values are in microseconds.

| Prompt / reply | Latency: small tables | Latency: large table | Latency: sidecar | Processor: small tables | Processor: large table | Processor: sidecar |
| :-- | --: | --: | --: | --: | --: | --: |
| 256 B / 256 B | -104 | -242 | +1,114 | -193 (27) | -357 (21) | +1,245 |
| 2 KiB / 256 B | -188 | -154 | +2,009 | -258 (54) | -189 (55) | +2,179 |
| 16 KiB / 256 B | -141 | -169 | +1,772 | -150 (136) | -160 (120) | +1,917 |
| 128 KiB / 256 B | +510 | +467 | +2,677 | +742 (825) | +705 (693) | +2,960 |
| 256 B / 2 KiB | -61 | -73 | +1,621 | -111 (46) | -123 (44) | +1,838 |
| 256 B / 16 KiB | -190 | -214 | +1,771 | -116 (130) | -172 (116) | +1,986 |
| 256 B / 128 KiB | +673 | +663 | +2,628 | +1,045 (855) | +913 (771) | +2,819 |
| 16 KiB / 16 KiB | -129 | -477 | +2,247 | -15 (208) | -133 (180) | +1,578 |

Up to 16 KiB, the guarded path was faster than the unguarded path and used less processor time, while the sidecar added 1.1 to 2.2 ms. The agents ran with `-redirect=true`, which hands a message directly to the peer socket on the Node. A run with redirect switched off has not been measured, so the share of the difference that comes from this setting is not known.

### Large Payloads, Three Sensitive Items on Each Side

| Prompt / reply | Latency: small tables | Latency: large table | Latency: sidecar | Processor: small tables | Processor: large table | Processor: sidecar |
| :-- | --: | --: | --: | --: | --: | --: |
| 1 MiB / 256 B | +8,124 | +6,054 | +6,460 | +10,040 (6,895) | +8,438 (5,631) | +7,856 |
| 5 MiB / 256 B | +37,992 | +30,421 | +27,877 | +48,358 (32,440) | +37,112 (28,491) | +37,986 |
| 256 B / 1 MiB | +6,274 | +5,894 | +5,610 | +8,078 (6,166) | +7,350 (5,604) | +6,274 |
| 256 B / 5 MiB | +32,742 | +29,862 | +18,282 | +35,182 (33,696) | +32,715 (31,304) | +23,802 |

At 1 MiB, the three paths are level. At 5 MiB with few sensitive items, the sidecar is ahead, most clearly for a 5 MiB reply. These sizes are stress cases. The Ollama library pages give a context window of 128K tokens for `gemma4:e2b` and 8K tokens for `smollm2:1.7b`, and the Gemini API documentation equates a token with [about 4 characters](https://ai.google.dev/gemini-api/docs/tokens). Applied as an approximation, this gives 128,000 x 4 = 512,000 characters (about 0.5 MB) and 8,000 x 4 = 32,000 characters (about 32 KB) per request.

### Heavy Masking

In these cases, 20, 50, or 90 percent of the prompt, or of the reply, is sensitive. The table shows the median latency added in microseconds, in the order small tables / large table / sidecar.

| Size and side | 20% | 50% | 90% |
| :-- | :-- | :-- | :-- |
| 2 KiB prompt | -106 / +63 / +2,276 | -96 / -92 / +1,887 | -65 / -67 / +1,796 |
| 2 KiB reply | -217 / -180 / +1,486 | -127 / -117 / +1,565 | -173 / -105 / +1,542 |
| 16 KiB prompt | -42 / -87 / +1,619 | +317 / +305 / +2,047 | +246 / +262 / +2,157 |
| 16 KiB reply | -108 / -59 / +1,884 | +329 / +211 / +2,269 | +273 / +177 / +2,287 |
| 1 MiB prompt | +23,846 / +24,049 / +210,747 | +36,548 / +34,648 / +311,678 | +32,109 / +31,445 / +345,287 |
| 1 MiB reply | +17,333 / +16,397 / +143,257 | +33,638 / +32,529 / +302,292 | +30,943 / +31,405 / +335,425 |
| 5 MiB prompt | +82,158 / +79,840 / +3,636,850 | +176,744 / +172,235 / +7,657,117 | +163,187 / +156,913 / +8,742,082 |
| 5 MiB reply | +82,653 / +79,775 / +3,600,772 | +160,060 / +155,022 / +7,889,734 | +150,287 / +150,389 / +8,765,305 |

With heavy masking, the added latency of the guard was 8 to 11 times lower than that of the sidecar at 1 MiB, and 43 to 58 times lower at 5 MiB (sidecar value divided by guard value, per case). The processor time added per request at 5 MiB was 119 to 270 ms for the guard and 3.6 to 8.8 s for the sidecar.

### Processor Time per GiB, and Memory

| Path | Processor time added | Bytes handled | Per GiB | Memory |
| :-- | --: | --: | --: | :-- |
| guard, small tables | 88.61 s | 3.12 GiB | 28.43 s | agent 14.5 MiB resident (24.7 peak) and 3.0 MiB of kernel maps, once per Node |
| guard, large table | 86.82 s | 3.17 GiB | 27.38 s | agent 15.6 MiB resident (39.0 peak) and 9.1 MiB of kernel maps, once per Node |
| sidecar | 311.83 s | 1.53 GiB | 204.29 s | 47.0 MiB resident, once per Pod |

The "Per GiB" column is the first column divided by the second, over the whole run. The sidecar handled fewer bytes because each case has a time budget, and its large heavy-masking requests took seconds each.

The memory charged to the Pods was read from the cgroup of each Pod every half second. Compared with the direct path, the guard added none: the differences were between -0.13 and -4.27 MiB for the sender Pod and the model Pod. Bursts shorter than half a second can be missed by this method.

### Real Models

These runs used a prompt of about 1 KiB with three sensitive items, with 5 timed requests per model and path, through the OpenAI-compatible endpoint of Ollama 0.40.21.

| Model | Path | Median request | Tokens generated | Inside the eBPF program (microseconds) | Sidecar process (microseconds) |
| :-- | :-- | --: | --: | --: | --: |
| gemma4:e2b | direct | 1.36 s | 20 | 0 | 0 |
| gemma4:e2b | sidecar | 1.28 s | 20 | 0 | 2,008 |
| gemma4:e2b | guard, small tables | 1.34 s | 20 | 64 | 40 |
| gemma4:e2b | guard, large table | 1.39 s | 20 | 69 | 0 |
| smollm2:1.7b | direct | 2.17 s | 43 | 0 | 0 |
| smollm2:1.7b | sidecar | 2.47 s | 47 | 0 | 2,233 |
| smollm2:1.7b | guard, small tables | 3.88 s | 48 | 86 | 47 |
| smollm2:1.7b | guard, large table | 3.55 s | 48 | 80 | 0 |

- **Masking:** On every guarded path, for both models, 0 of 3 prompt items were readable in the model's answer, and the address in a non-streamed reply was masked.
- **Streamed Replies:** The address stayed readable on all three guarded paths for both models.
- **Inspection Cost per Request:** The inspection took 64 to 86 microseconds inside the eBPF program, against 2.0 to 2.2 ms of sidecar processor time.
- **Request Time Belongs to the Model:** The medians of Gemma are within 0.11 s of each other. SmolLM2 was slower on the guarded paths in this run. Masking changes the prompt, and the model then wrote 48 tokens instead of 43.

### Operations

| What | Measured |
| :-- | :-- |
| Rule change takes effect, agent watching the ConfigMap through the API | 1.64 to 1.68 s |
| The same with a ConfigMap mounted as files | 9 to 61 s |
| Rule added in Headlamp (agent 0.13): compile time, small tables / large table | 1.4 s / 6.5 s, no restart |
| Agent restart under load (agent 0.13, pinned): requests that arrived with readable sensitive data | 0 of 736 on new connections, 0 of 736 on one open connection |
| Cost of pinning: processor time per GiB, agent 0.10 unpinned / agent 0.11 pinned | 27.29 s / 27.72 s (small tables) |

The delay with a mounted ConfigMap matches the Kubernetes documentation, which describes it as [the kubelet sync period plus a cache propagation delay](https://kubernetes.io/docs/concepts/configuration/configmap/).

### Cloud Model

With `gemini-3.8-flash` on Google Cloud reached through the Node-local gateway, the log of the gateway showed the prompt arriving with asterisks in place of the email address. The Pod also received asterisks in place of an address that the model wrote in a non-streamed reply. The agent was unchanged, and the gateway itself inspects nothing.

### 🧪 Kernel Matrix

The table shows which kernels accept the programs of the guard (`dlp-agent -verify-only`), as measured on December 6, 2026 on disposable virtual machines and on the workstation:

| Kernel | Distribution | Result | Reason given by the verifier |
| :-- | :-- | :-- | :-- |
| 6.1.0-57 | Debian 12 | rejected | The kernel lacks functions that the program calls (`bpf_iter_num_new` and others) |
| 6.12.118 | Debian 13 | rejected | Instruction limit: "BPF program is too large. Processed 1000001 insn" |
| 7.0.0-1021 | Ubuntu 24.04 and 26.04 | rejected | The same instruction limit |
| 7.1.6 | workstation, and Debian cloud kernel on a virtual machine | loads | 897,636 instructions processed (workstation) |
| 7.3.0-1005 | Ubuntu 26.10 | loads | 897,636 instructions processed |

The verifier stops at [1 million instructions](https://docs.kernel.org/bpf/bpf_design_QA.html). Where the guard loads, it uses 897,636 / 1,000,000 = 89.8 percent of that budget. The details, along with the separate account of kernel TLS, are available in [docs/kernel-tls-experiment.md](docs/kernel-tls-experiment.md).

---

## ⚠️ Words of Caution

This section outlines the points that require attention before running or adapting the lab:

- **Kernel Version First:** The programs load on kernels 7.1.6 and 7.3.0, and they are rejected on 7.0.0, 6.12.118, and 6.1.0. Kernel 7.2 was not tested. A kernel update can change the verdict of the verifier, because the guard uses about 90 percent of the instruction budget.
- **Mount the BPF File System Once:** Mounting it a second time over the first mount hid the kept guard from the next agent. The agent now refuses to start when another guard for its port is already attached and it has nothing to take over. The `scripts/mount-bpffs.sh` script uses the idempotent form, and `make reset-guard` recovers from this state.
- **One Guard per Port:** Two agents on one Node must guard different ports.
- **Streamed Replies Are Not Masked:** In a reply streamed token by token, the address stayed readable on every guarded path, for both real models. Prompts, and replies sent in one piece, were masked.
- **A Secret Split Across Two Sends Is Only Partly Masked:** The part that left with the first send stays readable, and the guard masks the rest.
- **A Kept Guard Stays:** With `-pin`, stopping or deleting the agent does not remove the guard from the kernel. This is the purpose of pinning, and it means that the removal is a separate, deliberate step: `make reset-guard`, `make teardown`, or the `-unpin` flag of the agent.
- **`-unpin` Was Tested in Loopback Only:** The `dlp-agent -unpin -pin=<directory>` command was verified in a container test and on the kernel 7.3 virtual machine, but not on the kind Node. On the Node, the tested removal is the reset in [`scripts/reset-guard.sh`](scripts/reset-guard.sh).
- **The Agent Is Privileged:** The DaemonSet runs the agent with `privileged: true` and mounts the cgroup tree and the BPF file system of the Node. Its Kubernetes permission is narrow: get, list, and watch on one ConfigMap.
- **Rule Edits Are Live:** A change to the ConfigMap takes effect within seconds on every agent that watches it: 1.64 to 1.68 s with the small tables, and about 6.5 s with the large table, which takes longer to compile. A rule set that does not compile is rejected, the previous rules remain in effect, and the log of the agent says so.
- **The Sidecar Configuration Is Not Generated from the Rules:** The patterns of the sidecar are a copy kept in two YAML files. A rule added to the ConfigMap, such as `EmployeeId` in the measured runs, is not present in the sidecar unless it is added there by hand.
- **Measurement Settings Have a Cost:** Just-In-Time (JIT) hardening was on, and the kernel statistics that provide the "inside the eBPF program" column add a small cost to every run of the program. Setting `DLP_STATS: "false"` in the DaemonSet turns the statistics off.
- **Cloud Tokens Are Short-Lived Secrets:** The Secret `gemini-token` holds a real access token of the signed-in account, and `make cloud-clean` deletes it. The `demo/ask-cloud.sh` and `demo/ask-cloud-tls.sh` scripts default to the author's project, so `PROJECT` must be set.
- **The Gateway Prints Prompts:** The `demo/05-cloud-gateway.yaml` manifest sets `SHOW_BODIES=1` so that the demonstration can show what arrived after masking. This setting writes the first 400 bytes of every request to the log of the Pod.
- **Kernel TLS Is Experimental:** It worked on kernel 7.1.6 only, and it cannot work on kernels that carry a later upstream change. Refer to the appendix for details.
- **Test Data Is Synthetic:** The card numbers, addresses, keys, and identifiers in this repository are made up for the tests.

---

## 🏭 Production Tips

This section outlines recommendations for using the guard outside the lab. Each recommendation rests on something that was measured or read in this repository, which is named in brackets:

- **Verify on the Target Kernel Before Rollout:** Run `dlp-agent -verify-only`, which loads the programs, prints the verdict of the verifier, and exits without attaching (flag in `agent/main.go`; this is how the kernel matrix was made). Repeat the check for every kernel update.
- **Start in Observe Mode:** Use `-mode=observe` to count matches without changing anything. The `mask` mode overwrites the matches, and the `drop` mode refuses the message (modes in `agent/main.go` and `agent/dlp.c`).
- **Pin the Guard and Mount the BPF File System Once:** Pin the guard, and mount the BPF file system once at Node start-up with the idempotent command (restart test: 0 unmasked requests with pinning; the double-mount incident).
- **Report Ready Only After the Guard Is Attached:** Kubernetes should treat the agent Pod as ready only when the guard is actually working. In the lab, the readiness probe of the DaemonSet runs `dlp-agent -probe`, which passes only after the rules are loaded and the guard is attached in the kernel. As a result, a rollout or restart of the agent is not reported as complete while new connections would still go unguarded (`deploy/agent-daemonset.yaml`).
- **Watch the Rules Through the API:** Use `-rules-configmap`, which applied a change in 1.64 to 1.68 s, whereas a mounted ConfigMap took 9 to 61 s.
- **Check Rules Before They Reach a Cluster:** Use `-check-rules`, which compiles a rule directory and prints the result without touching the kernel. Rules may use literals, character classes, groups, alternation, and repetition. Anchors and word boundaries are not supported (`deploy/dlp-rules.yaml`).
- **Choose the Table Layout by Payload Size:** The large table was faster from 1 MiB upwards, and it costs 6.1 MiB more kernel memory (9.1 MiB - 3.0 MiB). Up to 128 KiB, the two layouts were within 0.35 ms of each other (largest difference: -129 against -477 microseconds for 16 KiB / 16 KiB). The large table also takes longer to compile after a rule change (6.5 s against 1.4 s).
- **Narrow the Scope with `-cgroup`:** The agent enrolls the sockets of the cgroup that it is given and of everything below it. The kernel TLS test agent guards a single Pod this way (`demo/ask-cloud-tls.sh`).
- **Turn Kernel Statistics Off Outside Measurements:** Use `-stats=false`, and read the counters from the metrics endpoint of the agent instead (`-metrics=:9100`).
- **Keep Encryption After the Guard:** For a model outside the Node, send plain HTTP to a gateway on the Node and let the gateway open the TLS connection (cloud model test).
- **Do Not Rely on the Guard for Streamed Replies:** Request non-streamed replies where the masking of replies matters (real-model test: the address stayed readable in every streamed reply).
- **Limit Who Can Edit the Rules:** The `rules-editor` role of the lab can update one ConfigMap and read the rest (`deploy/headlamp.yaml`). Removing a rule switches a protection off, so the rule object deserves the same review as code.

---

## ⚠️ Limitations

This section outlines what the guard does not do, along with the trade-offs against the sidecar, to provide a balanced overview. Each item was measured or read in the code:

### 1. Kernel Dependence

- **The Limit:** The guard requires kernel 7.1 or newer, and only x86-64 was tested. The verifier rejects the programs on 7.0.0, 6.12.118, and 6.1.0. The scan loop uses 89.8 percent of the verifier's instruction budget, so a larger program or a stricter verifier can push it over the limit.
- **Trade-off:** A sidecar runs on any kernel, whereas a kernel guard has to be verified for every kernel version.

### 2. Streamed Replies Are Not Masked

- **The Limit:** In a reply streamed token by token, each token travels in its own event, so a secret is never contiguous on the wire. The address stayed readable on every guarded path, including the sidecar path. The [agentgateway documentation](https://agentgateway.dev/docs/standalone/latest/llm/prompt-guards/regex/) states that its mask action applies only to a buffered response, and that a streamed response needs the reject action with streaming guardrails enabled, which the configuration of the lab does not use.
- **Mitigation Strategy:** Use non-streamed replies where the masking of replies matters. Prompts are not affected.

### 3. A Secret Split Across Two Sends Is Only Partly Masked

- **The Limit:** The guard remembers a match in progress between sends. However, the first part has already left when the rest arrives, so only the rest is masked.
- **Trade-off:** A proxy that buffers the whole request does not have this limit, and it pays for that with the latency and memory shown above.

### 4. Only What the Kernel Can Read

- **The Limit:** The guard sees plain bytes on a guarded Linux TCP socket (`sockops` enrolls established IPv4 and IPv4-mapped IPv6 TCP connections in `agent/dlp.c`). Traffic that never crosses an unencrypted Linux IPv4 TCP socket is not covered:
  - **User-Space TLS (HTTPS):** A client that encrypts in user space hands opaque ciphertext to the kernel (with ordinary TLS, a loopback server saw 3 of 3 items, and the cloud model saw the address that it was sent).
  - **Pure IPv6:** Connections between two IPv6 addresses are not enrolled. IPv4 connections, and IPv4 connections accepted on dual-stack sockets, are enrolled.
  - **Non-TCP Protocols:** Protocols such as HTTP/3 (QUIC) run over UDP sockets rather than TCP sockets, so `sockops` does not enroll them.
  - **Non-TCP Local Inter-Process Communication (IPC) and In-Process Models:** Communication over Unix domain sockets, shared memory, or an embedded in-process inference library never crosses a TCP socket.
  - **Kernel-Bypass Networking (for example, DPDK):** User-space networking stacks bypass the TCP socket layer of the Linux kernel completely.
- **Mitigation Strategy:** Use the Node-local gateway. Kernel TLS is not a general answer. Refer to the appendix for details.

### 5. Byte-Level Matching, No Protocol Knowledge

- **The Limit:** Rules are regular expressions over the byte stream. A rule that can begin with a letter, digit, or underscore matches only at the start of a word, so `card 4111...` matches and `ref4111...` does not. Anchors and word boundaries are not supported. At most 31 rules fit, in at most four state machines. A masked request keeps its length. In `drop` mode, the message is refused in the kernel, and no HTTP reply explains why.
- **Trade-off:** The sidecar parses the request and can reject it with an explanation.

### 6. Large Payloads with Few Sensitive Items

- **The Limit:** At 5 MiB with three sensitive items, the sidecar added less latency than the guard, by up to 14 ms for a 5 MiB reply (32,742 - 18,282 = 14,460 microseconds, small tables).
- **Context:** Such payloads are beyond what the models of the lab accept in one request.

### 7. Privileged Agent, One Guard per Port

- **The Limit:** The agent needs a privileged container to load and attach the programs. One agent guards one TCP port, and a second port needs a second agent.

### 8. Scope of the Measurements

- **The Limit:** The measurements come from one workstation, one kernel, x86-64, a kind cluster, and synthetic traffic from one client. Nothing was measured on ARM or on small edge devices.

---

## 🧪 Experimental Appendix: Kernel TLS

For the experiment that extends masking to connections that the kernel itself encrypts, refer to the experimental appendix:

- **[`docs/kernel-tls-experiment.md`](docs/kernel-tls-experiment.md):** Records the attempt to mask prompts and replies on connections that the kernel itself encrypts (kernel TLS), tested against Gemini, and explains why it is not part of the supported lab: it works only on kernels without one upstream change that newer kernels and stable updates carry. The same file holds the full kernel matrix and the virtual-machine method behind it.

---

## 🧠 Key Takeaways

- **A Kernel Guard Acts on What the Kernel Can Read:** The guard covers a plain-text IPv4 (or IPv4-mapped IPv6) Linux TCP hop, in order, on a guarded port. It does not cover user-space TLS, UDP/QUIC (HTTP/3), pure IPv6, local IPC, or kernel-bypass stacks (DPDK). Inside that boundary, it masked everything that the sidecar masked.
- **The Guard Was the Cheaper Path for the Payload Sizes That Edge Models Accept:** It added no latency up to 16 KiB with few sensitive items and about half a millisecond at 128 KiB. It took 64 to 86 microseconds of inspection per real-model request against about 2 ms in the sidecar, and it added no memory to the Pods.
- **The Sidecar Is Ahead in One Corner:** The sidecar added less latency for bodies of several mebibytes with few sensitive items.
- **The Gap Is Wide Under Heavy Masking:** The added latency of the guard was 8 to 11 times lower at 1 MiB and 43 to 58 times lower at 5 MiB.
- **Streamed Replies Are Not Masked:** Neither guard, as configured, masks streamed replies.
- **Operations Decide Adoption:** Rule changes that take effect within seconds and without a restart, and a guard that stays attached while its agent restarts, are what make a kernel guard usable.
- **The Kernel Version Is Part of the Design:** The same source was accepted by two kernel versions and rejected by three.
- **Encrypt After the Guard for a Cloud Model:** A gateway on the Node covers both directions with the unchanged agent.

---

## 👥 Speakers

### Ayo Salawu

- **Title**: Senior Software Engineer, Google
- **LinkedIn**: [linkedin.com/in/ayo-salawu-b9b3015](https://www.linkedin.com/in/ayo-salawu-b9b3015/)
- **X**: [@cloudasal](https://x.com/cloudasal)

### Anmol Krishan Sachdeva

- **Title**: Staff Architect and Delivery Executive, Google
- **LinkedIn**: [linkedin.com/in/greatdevaks](https://www.linkedin.com/in/greatdevaks)
- **X**: [@greatdevaks](https://x.com/greatdevaks)

---

## ⚠️ Disclaimer

- The content and views presented during the session and in this repository are the authors' own and not of any organizations they are associated with or employed at.
- **The code shown in this repository is for illustration and educational purposes only.**
  - It is not production-grade; error handling, security, and scalability are not fully addressed.
- All test data is synthetic.
- This repository is the reference blueprint for the talk. Refer to the Limitations section before using it outside a test cluster.

---

## 📜 License

This repository is licensed under the [Apache License 2.0](LICENSE).

The eBPF program [`agent/dlp.c`](agent/dlp.c) keeps its own license declaration, `Dual MIT/GPL`, in its `license` section. The kernel reads that declaration when the program is loaded. A program that uses helper functions marked "GPL only", or that calls kernel functions directly as this one does, must declare a GPL-compatible license ([BPF licensing](https://docs.kernel.org/bpf/bpf_licensing.html)).

---

## 🙏 Acknowledgments

This lab is built on the work of the following projects:

- The [Linux kernel](https://docs.kernel.org/bpf/) BPF and networking subsystems.
- [ebpf-go](https://ebpf-go.dev/) by the Cilium project, for loading, attaching, and pinning, and for `bpf2go`.
- [kind](https://kind.sigs.k8s.io/) and [Kubernetes](https://kubernetes.io/).
- [agentgateway](https://agentgateway.dev/), the baseline in every comparison.
- [Ollama](https://ollama.com/), with the [Gemma 4](https://ollama.com/library/gemma4) and [SmolLM2](https://ollama.com/library/smollm2) models.
- [Headlamp](https://headlamp.dev/), for the rules UI.
- [Runme](https://runme.dev/), for the notebook form of the lab.
