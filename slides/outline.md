# Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs

## Talk
- Organizer: The Linux Foundation
- Event: ONE Summit Japan
- Date: December 10, 2026 | Thursday
- Location: Tokyo, Japan
- Hashtag: #ONESummit
- Speakers: Ayo Salawu (Senior Software Engineer, Google) & Anmol Krishan Sachdeva (Staff Architect and Delivery Executive, Google)

## Disclaimer wording
- Personal Views: All views shared today are our personal views, not those of any organization we are associated with or our past/present employers.
- Synthetic Test Data: Every sensitive information like card number, SSN, email address, phone number, and API key shown is synthetic test data.
- Reference Blueprint: The repository demonstrated in this session provides a reference blueprint. Review the Limitations slide (Slide 14) and the repository's Limitations section before using it outside a test cluster.

## Method note
- Benchmark note: Interleaved 3-round runs on a 16-CPU x86-64 Linux 7.1.6 test cluster (kind); setup in Appendix B and raw data in the repository.

## References
- L1: https://github.com/g-greatdevaks/ebpf-driven-dlp | Reference repository

---

## Slide 1: Cover
- kind: intro
- time: 0:30
### Speaker notes
- Welcome everyone to ONE Summit Japan in Tokyo.
- Today, we look at preventing sensitive data leaks in Edge LLMs (prompts and replies) directly inside the Linux kernel with eBPF.
- We will walk through edge LLM workload traits, the existing sidecar proxy pattern, a sidecarless eBPF architecture, live demos, measured results, and practical limitations.
### Sources
- Event schedule and repo README.md.

## Slide 2: Speakers
- kind: intro
- time: 0:30
### Speaker notes
- Quick introductions: one sentence each.
- Both of us work with enterprise teams running Kubernetes, API gateways, and AI workloads.
- All code, benchmarks, and lab steps shown today are available in the open-source reference repository.
### Sources
- Sessionize speaker profiles (`https://sessionize.com/AyoS`, `https://sessionize.com/greatdevaks`).

## Slide 3: Session Disclaimer
- kind: intro
- time: 0:20
### Speaker notes
- Brief disclaimer before we begin.
- All views shared today are our personal views, not those of any organization we are associated with or our past/present employers.
- Every sensitive information like card number, SSN, email address, phone number, and API key shown is synthetic test data.
- The repository demonstrated in this session provides a reference blueprint; Slide 14 outlines its exact technical limitations before non-test use.
### Sources
- Disclaimer wording and README.md Limitations section.

## Slide 4: Agenda
- kind: intro
- time: 0:30
### Speaker notes
- Five focused areas followed by live cluster demos, benchmark analysis, and Q&A.
- We start with Edge LLM workload traits and the sensitive data exposure problem, then examine per-pod sidecars versus a sidecarless eBPF kernel guard.
- Next we run live demos, review the measured results and sidecar vs. sidecarless summary, and close with where each approach wins and its technical limitations.
### Sources
- Session structure.

## Slide 5: 01 · Edge LLM Context
- kind: core
- time: 0:50
### Speaker notes
- Before looking at security patterns, it helps to ground the discussion in how Edge LLMs behave.
- Edge nodes typically run compact Small Language Models (SLMs) and domain-specific models tuned for narrow tasks rather than large generalist cloud models.
- Their context windows are bounded — for instance, SmolLM2 1.7B has an 8K-token window (~32 KB) and Gemma 4 E2B has a 128K-token window (~0.5 MB) — and typical interactive prompts sit in the 1 to 16 KiB range.
- Edge hardware runs under tight RAM and CPU budgets shared between model weights, KV cache, and application pods, with most calls staying local over HTTP and falling back to a cloud-hosted model like Gemini only when needed.
### Sources
- `README.md` (Ollama library context windows, Gemini API token approximation).

## Slide 6: 01 · Problem Statement
- kind: core
- time: 1:00
### Speaker notes
- Applications assemble prompts from user input — card numbers, SSNs, emails, phone numbers, and API keys leave edge pods in unredacted LLM traffic, and unguarded replies can echo secrets back.
- Traffic heads either to a local model runtime on the same edge node or to a cloud fallback such as Gemini.
- Because edge nodes already have limited RAM and CPU competing for model weights and KV cache, any DLP layer must carry minimal resource overhead.
- Solving this inside every application forces teams to add DLP SDKs, rewrite prompt code, and rebuild every service.
### Sources
- `demo/send-pii.sh`, `README.md`.

## Slide 7: 02 · Existing Pattern: Sidecar Proxies
- kind: core
- time: 1:00
### Speaker notes
- The established Kubernetes pattern for transparent DLP without app changes is the per-pod sidecar proxy.
- Sidecars bring real strengths: protocol-aware HTTP and JSON parsing, structured rejection errors, zero app code changes, and independence from the host Linux kernel version.
- On resource-constrained edge nodes, however, per-pod duplication hurts: every proxy process typically takes tens of MiB and multiplies linearly with each pod, leaving less RAM for model weights and KV cache.
- Routing through a local proxy also adds a second TCP connection (app -> localhost proxy -> model) and an extra user-space copy, adding low-millisecond latency on small prompts and noticeable CPU overhead under heavy regex redaction, while coupling security to admission webhooks and pod restarts.
- Note that these orders of magnitude reflect local benchmarks prepared for this session; we will show the exact lab setup and measured numbers after the demos on Slides 12 and 13.
### Sources
- `README.md`, `results/20261206T110741Z-compare/`.

## Slide 8: 02 · Sidecarless Approach & Architecture
- kind: core
- time: 1:00
### Speaker notes
- A sidecarless approach moves enforcement out of individual pods and down into the shared Linux kernel on the worker node.
- One DaemonSet agent runs per node to compile DLP rules and manage policy, adding zero containers and zero megabytes of resident memory to workload pods.
- Traffic is inspected and redacted in-path at the kernel socket layer with no loopback proxy hop and no extra user-space copy.
- Because the compiled rule tables live in pinned kernel maps, the control plane and data plane are decoupled — enforcement continues uninterrupted even while the DaemonSet agent restarts.
### Sources
- `README.md`, `agent/main.go`, `agent/dlp.c`.

## Slide 9: 02 · eBPF-Based Approach & Demo Setup
- kind: core
- time: 1:45
### Speaker notes
- Here is how the eBPF-based approach works inside the Linux kernel, alongside the control-plane components used in the live demo.
- First, `sockops` enrols TCP sockets connecting to or from the guarded port into a `sockhash` map.
- Second, `sk_msg` runs on every send, scans bytes through compiled Deterministic Finite Automaton (DFA) lookup tables, overwrites matches with asterisks in place, and redirects same-node traffic straight to the peer socket.
- Why DFA tables? Because the eBPF verifier forbids backtracking regex engines in the kernel — the Go agent compiles regex rules into flat DFA state tables in user space so each byte is scanned with a simple table lookup.
- Each DFA state tracks byte-by-byte match progress (idle, in-progress match candidate, or accepting match). We test two table layouts in the demos and benchmarks: small tables (up to 4 tables of 2,048 states, ~3 MiB kernel maps, faster rule recompilation) and one large merged table (8,192 states, ~9 MiB, fewer lookups per byte on multi-MiB payloads).
- In this demo setup, rules live in a Kubernetes `dlp-rules` ConfigMap edited through Headlamp UI; the Go DaemonSet agent watches it over the Kubernetes API and pins maps under `/sys/fs/bpf` so restarts leave zero unguarded gap.
### Sources
- `agent/dlp.c`, `agent/compile.go`, `agent/main.go`, `README.md`.

## Slide 10: Demo 1 · Local Redaction, Benchmark & Real Model
- kind: demo
- time: 3:30
### Speaker notes
- Phase 1 sends five synthetic PII items (`send-pii.sh`) and asks Gemma 4 to repeat a card number (`ask-model.sh`) — the model only ever receives asterisks.
- Phase 2 runs the 1-round 4-path benchmark (`bench-all.sh 1 demo`) comparing direct, small guard, large guard, and sidecar, then regenerates `results/report.html`.
- Phase 3 times Gemma 4 across all four paths (`bench-models.sh 2`) to show microsecond-scale eBPF inspection relative to model inference time.
### Sources
- `demo/send-pii.sh`, `demo/ask-model.sh`, `demo/bench-all.sh`, `demo/report.py`, `demo/bench-models.sh`.

## Slide 11: Demo 2 · Live DLP Rule Reload, Zero-Gap Restart & Cloud LLM Gateway
- kind: demo
- time: 3:00
### Speaker notes
- Phase 4 demonstrates live DLP rule updates: send `ORD-12345678` unmasked, add `OrderId` to `dlp-rules` in Headlamp without restarting pods, and confirm immediate masking (1.4 s small / 6.5 s large).
- Next, run `test-restart.sh` to restart the DaemonSet agent under load; pinned BPF maps keep 0 of 736 requests leaked across both new and open connections.
- Phase 5 refreshes the short-lived GCP OAuth token (`refresh-gemini-token.sh`) and sends a request to Gemini through the node-local egress gateway (`ask-cloud.sh`).
- Gateway logs verify masked asterisks arrived prior to TLS encryption to Google Cloud, and non-streamed replies are masked on return.
### Sources
- `demo/check-rule.sh`, `demo/test-restart.sh`, `demo/refresh-gemini-token.sh`, `demo/ask-cloud.sh`.

## Slide 12: 04 · Measured Results
- kind: core
- time: 1:45
### Speaker notes
- Now let's review the full 3-round interleaved benchmark measurements behind what we just demonstrated.
- Few secrets (3 items per side): up to 16 KiB the kernel guard adds <= 0 ms median latency; at 128 KiB it adds 0.5 ms vs. 2.7 ms for the sidecar.
- Heavy redaction (20% to 90% sensitive): the guard incurs ~9.5x lower mean added latency at 1 MiB (6 cases) and ~49x lower at 5 MiB (80–177 ms vs. 3.6–8.8 s).
- With real models on Ollama, eBPF inspection takes 64 to 86 microseconds vs. 2.0 to 2.2 ms of sidecar CPU per ~1 KiB prompt; sidecar wins at 5 MiB with few secrets (5 MiB reply: +18.3 ms vs. +29.9–32.7 ms).
### Sources
- `results/20261206T110741Z-compare/cases.csv`, `results/20261206T111811Z-models/models.csv`.

## Slide 13: 04 · Sidecar vs. Sidecarless Summary
- kind: core
- time: 1:15
### Speaker notes
- Pulling the demos and benchmarks together into a direct side-by-side summary.
- Memory: 47.0 MiB resident per pod for the sidecar vs. 14.5 MiB agent + 3.0 MiB maps once per node (0 MiB in workload pods) for the kernel guard.
- Latency and CPU: +1.1 to +2.2 ms vs. <= 0 ms on <= 16 KiB payloads, and 204.3 seconds of CPU time per GiB vs. 27.4 to 28.4 seconds of CPU time per GiB (~7.2x less CPU time per GiB across the 36-case suite).
- Lifecycle: webhook injection and pod restarts vs. node-wide port enforcement with pinned maps surviving restarts (0 leaked).
- Keep the nuance clear: sidecars still win on multi-MiB payloads with sparse secrets, older kernels (< 7.1), and protocol-aware HTTP/JSON error responses.
### Sources
- `results/20261206T110741Z-compare/cases.csv`, `memory`, `run.txt`, `pods.csv`.

## Slide 14: 05 · Takeaways & Limitations
- kind: core
- time: 1:45
### Speaker notes
- A kernel guard inspects only plaintext IPv4 (and IPv4-mapped IPv6) TCP bytes visible at the Linux socket boundary.
- It does not cover pod-encrypted TLS, non-TCP protocols (UDP / QUIC / HTTP/3), pure IPv6, local IPC or in-process models, or kernel-bypass networking stacks (such as DPDK).
- For edge-sized payloads (<= 128 KiB), heavy redaction, and RAM-constrained nodes, eBPF eliminates per-pod proxy memory and uses >7x less CPU per GiB.
- For cloud-hosted fallback models, place a node-local egress gateway after the guard so the same agent masks prompts and replies before TLS encryption.
- Review all five limitations on the right — especially Linux 7.1.6/7.3 kernel support, unmasked token streaming, split socket sends, and TCP-only scope — before non-test deployment.
### Sources
- `README.md`, `docs/kernel-tls-experiment.md`, `results/20261206T110741Z-compare/`.

## Slide 15: Closing & Q&A
- kind: closing
- time: 0:30
### Speaker notes
- The reference repository — eBPF C program, Go DaemonSet agent, Runme playbook, stored benchmark runs, and charts — is open on GitHub.
- Thank you for joining us in Tokyo. We welcome your questions.
### Sources
- Repository URL and session details.

## Slide 16: Appendix A · CPU, Memory & Real Models
- kind: appendix
- time: 0:00
### Speaker notes
- Reference data for Q&A on CPU efficiency, resident memory, and real-model inspection cost.
- Across all 36 benchmark cases, the guard added 27.4 to 28.4 s CPU per GiB vs. 204.3 s/GiB for the sidecar.
- Cgroup `memory.current` sampled every 0.5 s confirmed 0 MiB added to workload pods by the kernel guard.
### Sources
- `results/20261206T110741Z-compare/{run.txt,memory,pods.csv}`, `results/20261206T111811Z-models/models.csv`.

## Slide 17: Appendix B · Experimental Setup & Stack
- kind: appendix
- time: 0:00
### Speaker notes
- Every benchmark run, CSV, and HTML chart is preserved in the repository under `results/`.
- Kernel eBPF runtime statistics were enabled during measurement so exact time inside eBPF could be reported (guard numbers include that slight stats overhead).
- Note the rule count: the benchmarked guard enforced 7 rules (including `EmployeeId`) while the sidecar enforced 6.
### Sources
- `results/20261206T110741Z-compare/meta.json`, `results/20261206T111811Z-models/meta.json`, `README.md`.
