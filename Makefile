SHELL := /bin/bash
UV    := uv

SIGFORGE_OLLAMA_MODEL ?= gemma3:1b

.PHONY: help bootstrap install install-uv install-ollama ollama-start ollama-pull \
        fetch-attack run dev api web build test test-cov lint format typecheck \
        eval eval-quick docker docker-down clean tag-release

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ----------------------------------------------------------------------------
# One-command setup
# ----------------------------------------------------------------------------

bootstrap: install-uv install install-ollama ollama-start ollama-pull fetch-attack ## Install everything needed to run Sigforge
	@echo ""
	@echo "✅ Sigforge is ready. Next:"
	@echo "    make test        # run the test suite"
	@echo "    make eval-quick  # run a 3-question eval smoke test"
	@echo "    make dev         # start API + web dev servers"

install-uv: ## Install the uv Python package manager if missing
	@command -v uv >/dev/null 2>&1 || \
	  (echo "Installing uv..." && curl -LsSf https://astral.sh/uv/install.sh | sh)

install: ## Install Python + web dependencies
	$(UV) sync --all-extras
	cd web && npm install

install-ollama: ## Install Ollama via Homebrew (macOS) or curl (Linux) if missing
	@command -v ollama >/dev/null 2>&1 || \
	  (if [[ "$$OSTYPE" == darwin* ]]; then brew install ollama; \
	   else curl -fsSL https://ollama.com/install.sh | sh; fi)

ollama-start: ## Start the Ollama server in the background if not already running
	@if ! curl -s http://localhost:11434/api/tags >/dev/null 2>&1; then \
	  echo "Starting ollama serve..."; \
	  nohup ollama serve >/tmp/ollama.log 2>&1 & \
	  sleep 2; \
	fi
	@curl -s http://localhost:11434/api/tags >/dev/null && echo "Ollama is running."

ollama-pull: ## Pull the Sigforge default model ($(SIGFORGE_OLLAMA_MODEL))
	ollama pull "$(SIGFORGE_OLLAMA_MODEL)"

fetch-attack: ## Fetch (or refresh) the MITRE ATT&CK Enterprise snapshot
	$(UV) run python -m sigforge.attack.fetch

# ----------------------------------------------------------------------------
# Dev / run
# ----------------------------------------------------------------------------

run: install ollama-start ollama-pull build ## One command: Ollama + model + web build + API on :8000
	@echo ""
	@echo "🚀 Sigforge is live at http://localhost:8000"
	@echo ""
	$(UV) run uvicorn sigforge.api.app:app --host 0.0.0.0 --port 8000

dev: ## Start the API with auto-reload for local development
	$(UV) run uvicorn sigforge.api.app:app --reload --port 8000

api: ## Run the API without reload (prod-style)
	$(UV) run uvicorn sigforge.api.app:app --host 0.0.0.0 --port 8000

web: ## Run the Vite dev server (http://localhost:5173)
	cd web && npm run dev

build: ## Build the web UI for production
	cd web && npm run build

# ----------------------------------------------------------------------------
# Quality
# ----------------------------------------------------------------------------

test: ## Run unit + integration tests (no LLM required)
	$(UV) run pytest -q

test-cov: ## Run tests with coverage report
	$(UV) run pytest --cov --cov-report=term-missing

lint: ## Ruff lint + format check
	$(UV) run ruff check .
	$(UV) run ruff format --check .

format: ## Ruff autofix + format
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck: ## Mypy strict over the sigforge package
	$(UV) run mypy -p sigforge

# ----------------------------------------------------------------------------
# Evaluation
# ----------------------------------------------------------------------------

eval: ## Run the full gold eval set against Ollama (writes docs/EVAL_RESULTS.md)
	$(UV) run python -m evals.run

eval-quick: ## Run the first 3 questions as a fast smoke test
	$(UV) run python -m evals.run --limit 3

# ----------------------------------------------------------------------------
# Docker
# ----------------------------------------------------------------------------

docker: ## Build and run API + Ollama via docker-compose
	docker compose up --build

docker-down: ## Stop the compose stack
	docker compose down

clean: ## Remove caches and build artifacts
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage dist build
	rm -rf web/dist web/*.tsbuildinfo
	find . -type d -name __pycache__ -exec rm -rf {} +
