# Everything runs in the tools container; the host needs Docker and make only.

export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)
export CARGO_DENY_VERSION ?= 0.21.0

COMPOSE := docker compose -f deploy/dev/compose.yml
# -T: no terminal, so a target also works from a script or a pipe.
RUN     := $(COMPOSE) run --rm -T tools

.PHONY: help tools check fmt fmt-check clippy deny test shell

help: ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

tools: ## Build the tools image
	$(COMPOSE) build tools

check: fmt-check clippy deny test ## Everything a commit must pass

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
