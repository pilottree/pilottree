# Everything runs in the tools container; the host needs Docker and make only.

export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)
export CARGO_DENY_VERSION ?= 0.21.0

COMPOSE := docker compose -f deploy/dev/compose.yml
# -T: no terminal, so a target also works from a script or a pipe.
RUN     := $(COMPOSE) run --rm -T tools
WEB     := $(COMPOSE) run --rm -T web

.PHONY: help tools check fmt fmt-check clippy deny test shell web-install web-check web-build e2e image agent-image demo-image demo demo-down release release-key

help: ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

tools: ## Build the tools image
	$(COMPOSE) build tools

check: fmt-check clippy deny test web-check ## Everything a commit must pass

fmt: ## Format the code
	$(RUN) cargo fmt --all

fmt-check:
	$(RUN) cargo fmt --all -- --check

clippy:
	$(RUN) cargo clippy --workspace --all-targets --locked -- -D warnings

deny: ## Licences and known vulnerabilities of the dependencies
	$(RUN) cargo deny check

test: ## Run the tests
	$(RUN) cargo test --workspace --locked

shell: ## A shell in the tools container
	$(COMPOSE) run --rm tools bash

web/node_modules: web/package.json web/package-lock.json
	$(WEB) npm ci
	@touch web/node_modules

web-install: ## Install the web console's dependencies (after changing package.json)
	$(WEB) npm install

web-check: web/node_modules ## Type-check the web console and its locale files
	$(WEB) npm run check

web-build: web/node_modules ## Build the web console into web/dist
	$(WEB) npm run build

image: ## Build the server image (pilottree:local)
	docker build -f deploy/Dockerfile -t pilottree:local .

agent-image: ## Build the agent's container image (pilottree-agent:local)
	docker build -f deploy/Dockerfile --target agent -t pilottree-agent:local .

demo-image: ## Build the image of the demonstration's stand-in machine (pilottree-demo:local)
	docker build -f deploy/Dockerfile --target demo -t pilottree-demo:local .

demo: image demo-image ## Run a demonstration at http://localhost:8080: made-up people, a stand-in machine, no AI account
	docker compose -f deploy/demo/compose.yml up

demo-down: ## End the demonstration and forget everything in it
	docker compose -f deploy/demo/compose.yml down --volumes

release-key: ## Make the release key, once (KEY=/a/path/outside/the/repository): docs/RELEASING.md
	sh deploy/release/key.sh "$(KEY)"

release: ## Make a release (VERSION=0.1.0 KEY=/path/to/the/release/key): docs/RELEASING.md
	sh deploy/release/build.sh --version "$(VERSION)" --key "$(KEY)"

e2e: ## Install from scratch; walk through the console, five people's sessions, operations and approvals, a deployment, turns and a delivery, agents, an update, a restore
	sh e2e/run.sh
