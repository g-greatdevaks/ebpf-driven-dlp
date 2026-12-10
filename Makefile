# Task runner for the lab. Every target wraps a script that already exists in
# scripts/ or demo/ and can be run again safely. 'make help' lists the targets.

CTX      := kind-edge-dlp
ROUNDS   ?= 3
REQUESTS ?= 5
TEXT     ?= card 4111 1111 1111 1111 and order ORD-12345678

.DEFAULT_GOAL := help

.PHONY: help preflight bootstrap cluster build images bpffs deploy demo-pods models \
	rules-ui rules-ui-token rules-ui-forward status demo show-rules check-rule ask-model \
	rule-reload restart-test bench-demo bench bench-models suite report \
	cloud-gateway refresh-cloud-token ask-cloud cloud-clean kernel-tls-experiment reset-guard \
	lint pre-commit-install run-pre-commit teardown clean

help: ## List the targets
	@awk 'BEGIN {FS = ":.*## "} /^##@ / {printf "\n%s\n", substr($$0, 5)} /^[a-z][a-z-]*:.*## / {printf "  make %-22s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##@ Setup

preflight: ## Check kernel version, architecture and tools; changes nothing
	@./scripts/preflight.sh

bootstrap: ## Run setup.sh: cluster, agent build, images, guard, demo pods, Headlamp
	@./setup.sh

cluster: ## Create the kind cluster edge-dlp (skipped if it exists)
	@./scripts/create-cluster.sh

build: ## Build the builder image and, in it, the agent binary agent/bin/dlp-agent
	@./scripts/build-agent.sh

images: ## Build the agent image and load it into the worker node; REBUILD=1 replaces existing tags
	@REBUILD='$(REBUILD)' ./scripts/build-images.sh

bpffs: ## Mount the BPF file system in the worker node, once
	@./scripts/mount-bpffs.sh

deploy: ## Deploy the rules and both agents; wait until the guard is attached
	@./scripts/deploy-guard.sh

demo-pods: ## Deploy sender, receiver and the stand-in model with its sidecar
	@./scripts/deploy-demo.sh

models: ## Deploy Ollama with gemma4:e2b and the real-model benchmark pod (large download)
	@./scripts/deploy-models.sh

rules-ui: ## Deploy Headlamp and the account that may edit the rules
	@./scripts/deploy-rules-ui.sh

rules-ui-token: ## Print a Headlamp login token for the account rules-editor (8 hours)
	@kubectl --context $(CTX) -n dlp-system create token rules-editor --duration=8h

rules-ui-forward: ## Forward http://localhost:4466 to Headlamp (runs until Ctrl-C)
	kubectl --context $(CTX) -n headlamp port-forward svc/headlamp 4466:80

status: ## Show nodes, pods, the loaded rules and what the agents report
	@kubectl --context $(CTX) get nodes
	@kubectl --context $(CTX) get pods -n dlp-system -o wide
	@kubectl --context $(CTX) get pods -n dlp-demo -o wide
	@for ds in dlp-agent dlp-agent-large; do \
		kubectl --context $(CTX) -n dlp-system logs daemonset/$$ds | grep -E "attached:|rules: loaded|WARNING" | tail -n 3 | cut -c1-220; \
	done

##@ Lab

demo: ## Send a card number, then five kinds of sensitive data, then check one text on every port
	./demo/send-prompt.sh
	./demo/send-pii.sh
	./demo/check-rule.sh '$(TEXT)'

show-rules: ## Print the rules the guard reads from the ConfigMap dlp-rules
	@kubectl --context $(CTX) get configmap dlp-rules -n dlp-system -o 'jsonpath={.data}'
	@echo

check-rule: ## Show whether TEXT is masked: make check-rule TEXT='order ORD-12345678'
	@./demo/check-rule.sh '$(TEXT)'

ask-model: ## Ask Gemma a question that contains a card number (needs 'make models')
	@./demo/ask-model.sh

rule-reload: ## Add and remove a rule and time how long the agent takes to load each change
	@./demo/time-rule-reload.sh

restart-test: ## Restart each agent under load and count requests that arrived unmasked
	./demo/test-restart.sh
	./demo/test-restart.sh dlp-agent-large 8081

##@ Benchmarks

bench-demo: ## Short comparison of guard and sidecar: four cases, one round, about a minute
	@./demo/bench-all.sh 1 demo

bench: ## Full comparison with the stand-in model: make bench ROUNDS=3
	@./demo/bench-all.sh $(ROUNDS)

bench-models: ## Real models behind the same four paths: make bench-models REQUESTS=5
	@./demo/bench-models.sh $(REQUESTS)

suite: ## Both benchmarks into one results folder, with its own report
	@./demo/bench-suite.sh $(ROUNDS) $(REQUESTS)

report: ## Rebuild results/report.html from every run under results/
	@python3 demo/report.py

##@ Cloud model

cloud-gateway: ## Store a fresh access token and deploy the node-local gateway (needs gcloud)
	@./scripts/deploy-cloud-gateway.sh

refresh-cloud-token: ## Refresh the short-lived GCP access token Secret and recreate cloud-gateway
	@./demo/refresh-gemini-token.sh

ask-cloud: ## Send two prompts to Gemini through the gateway: make ask-cloud PROJECT=<project id>
	@test -n "$(PROJECT)" || { echo "error: set PROJECT to a Google Cloud project, for example: make ask-cloud PROJECT=<project id>" >&2; exit 1; }
	@PROJECT='$(PROJECT)' ./demo/ask-cloud.sh

cloud-clean: ## Delete the access token and the pods that mount it
	@kubectl --context $(CTX) -n dlp-demo delete pod cloud-gateway tls-client --ignore-not-found
	@kubectl --context $(CTX) -n dlp-demo delete secret gemini-token --ignore-not-found

kernel-tls-experiment: ## EXPERIMENTAL, see docs/kernel-tls-experiment.md: make kernel-tls-experiment PROJECT=<project id>
	@test -n "$(PROJECT)" || { echo "error: set PROJECT to a Google Cloud project" >&2; exit 1; }
	@PROJECT='$(PROJECT)' ./demo/ask-cloud-tls.sh

##@ Maintenance

reset-guard: ## Remove the kept guard from the kernel, mount the BPF file system once, deploy the agents again
	@./scripts/reset-guard.sh deploy

lint: ## Syntax checks for shell, Python, JSON and YAML; needs no cluster
	@./scripts/lint.sh

pre-commit-install: ## Install the pre-commit git hooks
	@pre-commit install

run-pre-commit: ## Run the pre-commit hooks on all files
	@pre-commit run --all-files

teardown: ## Run cleanup.sh: remove the guard from the kernel and delete the cluster
	@./cleanup.sh

clean: ## Delete local build outputs: the agent binary and the files bpf2go generates
	@rm -rf agent/bin
	@rm -f agent/*_bpfel.go agent/*_bpfeb.go agent/*_bpfel.o agent/*_bpfeb.o
	@echo "removed agent/bin and the generated bpf2go files; 'make build' creates them again"
