# Contributing

This guide outlines how to report a problem and how to propose a change to this repository.

## 🐛 Reporting Issues

A problem is reported by opening a GitHub issue. The issue should contain the following:

- **Title:** A descriptive title.
- **Steps to Reproduce:** The steps that reproduce the problem, along with the output of the failing command.
- **Host Details:** The output of `make preflight`, which prints the kernel release, the architecture, and the tool versions. Most load failures of the guard are decided by the kernel version. Refer to the kernel matrix in [docs/kernel-tls-experiment.md](docs/kernel-tls-experiment.md#kernel-matrix).

Reports must not contain real personal data, access tokens, or project credentials. The lab uses synthetic test values only, and a report should do the same.

## 🚀 Submitting Pull Requests

1. Fork the repository and create a branch for the change.
2. Run the local checks listed below.
3. Describe in the pull request what was run and on which kernel. A change to `agent/dlp.c` is accepted by one kernel version and rejected by another, so the kernel release belongs in the description.
4. Open the pull request against the default branch.

## ✅ Local Check Commands

The table lists the commands that check a change before it is proposed:

| Command | What it checks | Needs |
| :-- | :-- | :-- |
| `make lint` | `bash -n` on every shell script, Python syntax, JSON and YAML parsing, and ShellCheck if it is installed | bash, python3 |
| `make build` | Compiles `agent/dlp.c` with bpf2go, and then runs `go vet`, the unit tests, and the build of the agent | Docker |
| `make pre-commit-install` | Installs the git hooks from `.pre-commit-config.yaml` | pre-commit |
| `make run-pre-commit` | Runs every hook on all files: YAML and JSON syntax, whitespace, file size, executable bits, ShellCheck, private keys, and secret scanning | pre-commit |
| `make bench-demo` | A one-minute run of the guard and the sidecar that ends with the masking check. It serves as a quick end-to-end test after a change to the agent | the lab cluster |

The unit tests in `agent/compile_test.go` run the rule compiler and the Go twin of the kernel logic (`agent/simulate.go`). They load nothing into a kernel. The `make build` target skips `TestGrowth`, which only reports how the tables grow as rules are added.

After a change to the agent, `make build` and `make images REBUILD=1` put the new build on the worker Node, and a restart of the agents, for example with `make restart-test`, brings it into use.

A change to the matching logic is made in both places, `agent/dlp.c` and `agent/simulate.go`, and the constants named "must match" in the comments are kept equal.

## 📏 Conventions

- **File Names:** New files and folders use lowercase kebab-case (`deploy-guard.sh`, `kernel-tls-experiment.md`). Go and Python sources follow the naming rules of their languages instead: Go file names are lowercase with underscores where a suffix has a meaning to the toolchain (`compile_test.go`, `dlp_bpfel.go`), and Python files are importable module names (`bench_compare.py`).
- **Shell Scripts:** Scripts use `bash` with `set -euo pipefail`, are safe to run a second time, and name the context `kind-edge-dlp` in every `kubectl` call. Shared settings live in `scripts/lib.sh`.
- **Documentation:** Documentation is dry and factual, written in the third person, and contains no figures without a stored run or a cited source behind them.
- **Test Data:** Only synthetic values are used, such as the card number `4111 1111 1111 1111` and addresses under `example.com`.
- **Secret Baseline:** A new synthetic value that the secret scanner reports is added to `.secrets.baseline` with `detect-secrets scan --baseline .secrets.baseline` after it has been checked by hand.
- **Generated Files:** The `agent/bin/` directory and the `*_bpfel.go`, `*_bpfeb.go`, and `.o` files that bpf2go writes are build outputs, and they are not committed. Of the benchmark runs under `results/`, only the two that the README quotes and `results/report.html` are committed.

## 🤝 Conduct

Contributors are expected to keep discussions professional and respectful.
