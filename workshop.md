# Interactive Lab Notebook: Kernel-Level AI Guardrails with eBPF

This notebook (runnable with [Runme](https://docs.runme.dev/)) walks through the lab of the talk titled "Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs", which got presented at The Linux Foundation's ONE Summit Japan 2026. The lab demonstrates a kernel guard that masks sensitive data in the prompts and replies of a Large Language Model (LLM) on the Node, and measures it against the sidecar proxy-based Data Leak Prevention (DLP) functionality implemented using agentgateway.

Every cell has a name and calls one Makefile target or one script of this repository. The cells are meant to be executed sequentially from top to bottom. Refer to [README.md](README.md) for the background, the architecture, and the full measurements.

> [!IMPORTANT]
> **Kernel Requirement:** The lab requires a Linux host with kernel 7.1 or newer on x86-64. Containers do not change this requirement, because kind Nodes and dev containers share the kernel of the host.

---

## 🛠️ Step 0: Host Check and Bootstrap

### Check the Host

The check prints the kernel release, the architecture, and the tool versions, and it changes nothing.

```bash {"name":"preflight","closeTerminalOnSuccess":"false"}
make preflight
```

_Expected output: a line such as `kernel 7.1.6-...: 7.1 or newer`, the tool versions, and `preflight passed`. On an older kernel, the check stops with a message that names the kernels on which the verifier rejected the guard._

### Bootstrap the Environment

The bootstrap creates the kind cluster `edge-dlp`, builds the agent inside the builder image, loads its image into the worker Node, mounts the BPF file system once, and deploys the rules, both agents, the demo Pods, and Headlamp. It can be run again at any time.

```bash {"name":"bootstrap","closeTerminalOnSuccess":"false"}
make bootstrap
```

_Expected output: the build ends with `ok  github.com/g-greatdevaks/ebpf-driven-dlp/agent` from the unit tests and a listing of `bin/dlp-agent`. The deployment ends with `daemon set "dlp-agent" successfully rolled out`, the same for `dlp-agent-large`, and one `attached: mode=mask redirect=true ...` line per agent._

### Verify the State

```bash {"name":"status","closeTerminalOnSuccess":"false"}
make status
```

_Expected output: two Nodes in state `Ready`. The Pods `dlp-agent-*` and `dlp-agent-large-*` in `dlp-system`, and `sender`, `receiver`, and `bench-model` in `dlp-demo`, are all `Running`. Each agent shows an `attached:` line and a `rules: loaded version ...` line that lists the rule names._

### Add the Real Models (Optional, Large Download)

This step deploys Ollama with `gemma4:e2b` and the benchmark Pod for real models. The Ollama image is about 5 GB, and the model adds several gigabytes more. The cells `ask-model` and `bench-models` below require this step, while every other cell works without it.

```bash {"name":"models","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make models
```

_Expected output: the model list of the `model` Pod with `gemma4:e2b`, then `pod/bench-llm condition met`._

---

## 🔒 Demo 1: Masking on the Node

### The Problem

An application sends a prompt to a model server on the same Node over plain HTTP. The prompt contains a card number. Nothing in the application or in the model server removes it.

### The Guard

The agent `dlp-agent` watches TCP port 8080 on the Node. Send one prompt with a card number from the `sender` Pod to the `receiver` Pod, which is an echo server on port 8080:

```bash {"name":"send-prompt","closeTerminalOnSuccess":"false"}
./demo/send-prompt.sh
```

_Expected output: the `SENT:` line shows the prompt with the card number `4111111111111111` as the application wrote it. The `REPLY:` line is the same text as the receiver got it and echoed it, with the 16 digits replaced by 16 asterisks._

Send a prompt with five kinds of sensitive data: a card number, a social security number, an email address, a phone number, and an Application Programming Interface (API) key. All values are synthetic.

```bash {"name":"send-pii","closeTerminalOnSuccess":"false"}
./demo/send-pii.sh
```

_Expected output: in the `REPLY:` line each of the five items is replaced by asterisks of the same length, and the rest of the sentence is unchanged._

### A Real Model (Requires the `models` Cell)

Ask Gemma, through the guarded port, to repeat the customer's message word for word. The message contains a card number.

```bash {"name":"ask-model","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
./demo/ask-model.sh
```

_Expected output: `APP SENT:` shows the card number. `MODEL SAID:` is the model's answer, which cannot contain the number because the model received asterisks. `TIME:` is the request time._

> [!NOTE]
> **Why the Reply Is Masked as Well:** The server's socket has the guarded port as its local port, so it is enrolled like the client's socket, and the same program runs when the server sends. A reply that is streamed token by token is not masked. Refer to the Limitations section of the README for details.

---

## 📝 Demo 2: Changing Rules without a Restart

### The Concept

The rules are regular expressions in the ConfigMap `dlp-rules` in the namespace `dlp-system`. Each agent watches that object through the Kubernetes API and compiles a changed rule set into new tables for the kernel program.

The rule set exists in three states. The file `deploy/dlp-rules.yaml` has six rules. The measured runs of the README had a seventh rule, `EmployeeId` = `EMP-[0-9]{6}`, which was added in Headlamp. This demonstration adds one more, `OrderId` = `ORD-[0-9]{8}`, which was the eighth rule on the cluster of the measured runs.

### Show the Rules That the Guard Reads

```bash {"name":"show-rules","closeTerminalOnSuccess":"false"}
make show-rules
```

_Expected output: the rules as one JSON object. A freshly bootstrapped cluster shows the six rules of the file: `CreditCard`, `Email`, `GoogleApiKey`, `PhoneNumber`, `PrivateKey`, and `Ssn`._

### Ensure That `OrderId` Is Absent

A freshly bootstrapped cluster has no `OrderId` rule, and this step is skipped. If an earlier session left the rule in place, open Headlamp with the two cells of "Add the Rule in Headlamp" below, remove the key `OrderId` in the editor of the ConfigMap, and save.

### Before the Change

Send a text with a card number and an order number over the unguarded port and over both guarded ports:

```bash {"name":"check-rule-before","closeTerminalOnSuccess":"false"}
./demo/check-rule.sh 'card 4111 1111 1111 1111 and order ORD-12345678'
```

_Expected output: three lines. On the unguarded port, the model received the text as sent. On both guarded ports, the card number is masked with asterisks and `ORD-12345678` is still readable, because no rule covers it yet. Two more lines show the rules that each agent has loaded._

### Add the Rule in Headlamp

Print a login token for the account `rules-editor`, which may read the cluster and change this one ConfigMap:

```bash {"name":"rules-ui-token","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make rules-ui-token
```

Forward a local port to Headlamp. The cell keeps running in the background:

```bash {"name":"rules-ui-forward","background":"true","excludeFromRunAll":"true"}
make rules-ui-forward
```

Open `http://localhost:4466`, log in with the token, open the ConfigMap `dlp-rules` in the namespace `dlp-system`, add the key `OrderId` with the value below, and save:

```yaml
OrderId: 'ORD-[0-9]{8}'
```

### After the Change

```bash {"name":"check-rule-after","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
./demo/check-rule.sh 'card 4111 1111 1111 1111 and order ORD-12345678'
```

_Expected output: on the unguarded port, the text is unchanged. On both guarded ports, the model now receives `please note card ******************* and order ************ and reply`, and each agent reports one more rule, with `OrderId` in the list. As measured, 8 rules were loaded without a restart. The small tables were compiled in 1.4 s, and the large table was compiled in 6.5 s._

### Return to the State of the File

Remove, by hand in the Headlamp editor, the keys that `deploy/dlp-rules.yaml` does not contain, which are `EmployeeId` and `OrderId`.

> [!NOTE]
> **Unequal Rule Sets:** The sidecar configuration contains neither `EmployeeId` nor `OrderId`. A benchmark that runs after a rule edit therefore compares a guard with more rules against a sidecar with fewer rules.

### Time a Rule Change

The script adds a rule with `kubectl patch`, waits for the agent to report it, and then removes it again:

```bash {"name":"rule-reload","closeTerminalOnSuccess":"false"}
make rule-reload
```

_Expected output: two lines of the form `the agent loaded the change after ... ms`. On the test workstation, the values were 1,640 to 1,680 ms._

> [!IMPORTANT]
> **A Rule Edit Is Live at Once:** Whoever can change this ConfigMap can switch a protection off. The account `rules-editor` of the lab can change this one object and nothing else.

---

## 🔁 Demo 3: Restarting the Agent under Load

### The Problem

A guard that detaches when its agent stops leaves every connection opened during a restart unguarded.

### The Verification

For 40 seconds, the script opens about 20 new connections per second to a guarded port and keeps one more connection open, with each request carrying three sensitive items. After 5 seconds, it restarts the agent's DaemonSet. The target does this for both agents, so it takes about a minute and a half.

```bash {"name":"restart-test","closeTerminalOnSuccess":"false"}
make restart-test
```

_Expected output per agent: `new connections:  ... requests, 0 arrived with readable sensitive data` and the same for `open connection`. In a run with agent image 0.13, both counts were 0 of 736 requests._

Confirm that the restarted agent took over the kept guard instead of starting a new one:

```bash {"name":"status-after-restart","closeTerminalOnSuccess":"false"}
make status
```

_Expected output: the `attached:` line of each agent ends with `(took over the guard kept under /sys/fs/bpf/dlp-8080)` or `.../dlp-8081`._

---

## 📊 Demo 4: Measuring the Guard against the Sidecar

### The Four Paths

One client sends the same request to the same stand-in model over four paths: directly (port 9000), through the guard with small tables (port 8080), through the guard with one large table (port 8081), and through the agentgateway sidecar (port 3000). The paths take turns inside every round.

### A One-Minute Run

```bash {"name":"bench-demo","closeTerminalOnSuccess":"false"}
make bench-demo
```

_Expected output: four cases (256 B, 16 KiB, and 1 MiB prompts with three sensitive items, and a 1 MiB prompt that is 50 percent sensitive), followed by the tables "latency added" and "processor time added", and then `every guarded path left 0 sensitive items readable in every case`. In a run on the test workstation, the 256 B case added +8 and -129 microseconds on the two guard paths and +1,710 on the sidecar path, while the heavy 1 MiB case added about 31,000 and 34,000 against about 500,000._

### The Full Comparison (About Ten Minutes on the Test Workstation)

```bash {"name":"bench","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make bench
```

_Expected output: the same tables over all 36 cases, and a results folder named `results/<time>-compare`._

### Real Models (Requires the `models` Cell)

```bash {"name":"bench-models","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make bench-models
```

_Expected output: per model and path, the median request time, the tokens generated, and the cost of the inspection. In the stored run, the inspection took 64 to 86 microseconds inside the eBPF program and about 2,000 to 2,200 microseconds of sidecar processor time per request, and the streamed reply was readable on every path._

### Rebuild the Report

```bash {"name":"report","closeTerminalOnSuccess":"false"}
make report
```

_Expected output: `results/report.html` is rewritten with charts over every run under `results/`. The file has no external resources and opens in any browser._

> [!NOTE]
> **Reading the Numbers:** Absolute times depend on the machine and on what else runs on it. The comparison that holds is between the paths inside one run.

---

## ☁️ Demo 5: A Cloud Model through a Node-Local Gateway (Optional)

### The Concept

The guard cannot read what a Pod has already encrypted. For a model outside the Node, the Pod sends plain HTTP to a gateway on the Node, on a port that the guard watches, and the gateway opens the HTTPS connection to the cloud. The guard masks on the plain-text hop in both directions.

### The Verification

This part requires a Google Cloud project with access to Gemini, and `gcloud` signed in. The first cell stores a short-lived access token in a Secret, and the token is never printed.

```bash {"name":"cloud-gateway","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make cloud-gateway
```

If the short-lived OAuth token expires (`HTTP 401`), refresh the Secret and recreate `cloud-gateway`:

```bash {"name":"refresh-cloud-token","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make refresh-cloud-token
```

```bash {"name":"ask-cloud","closeTerminalOnSuccess":"false","excludeFromRunAll":"true","promptEnv":"always"}
export PROJECT="<project id>"
make ask-cloud PROJECT="$PROJECT"
```

_Expected output: for the first prompt, `the answer does not contain the real address, so the model never saw it`, and one item masked by the guard. For the second prompt, the address that the model wrote arrives as asterisks. The last lines show the prompt as it arrived at the gateway, with asterisks in place of the address._

Delete the token and the Pods that mount it:

```bash {"name":"cloud-clean","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make cloud-clean
```

> [!IMPORTANT]
> **The Access Token Is a Secret of the Signed-In Account:** It expires on its own after a short time, and the `cloud-clean` cell should still be run at the end of every session.

---

## 🧹 Teardown

Remove the guard from the kernel and delete the cluster:

```bash {"name":"teardown","closeTerminalOnSuccess":"false","excludeFromRunAll":"true"}
make teardown
```

_Expected output: `bpf mounts left: 0`, `guard programs left: 0`, then the deletion of the kind cluster `edge-dlp` and `teardown complete`._

---

## 🧠 Key Takeaways

- **The Guard Acts Where the Kernel Can Read:** The guard sees plain bytes, in order, on a guarded port. Prompts and non-streamed replies on the Node were masked in every case.
- **Small Payloads Cost Nothing Measurable:** The guard added no latency up to 16 KiB with few sensitive items, against 1.1 to 2.2 ms for the sidecar.
- **Operations Without a Restart:** Rules change within seconds and without a restart, and the guard stays attached while its agent restarts.
- **Streamed Replies Are Not Masked:** Neither the guard nor the sidecar, as configured, masks streamed replies.
- **The Kernel Version Decides:** The programs load on kernels 7.1.6 and 7.3.0, and they are rejected on 7.0.0, 6.12.118, and 6.1.0.
- **Encrypt After the Guard for a Cloud Model:** A gateway on the Node keeps both directions covered.
