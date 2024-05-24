SHELL := /bin/bash
.DEFAULT_GOAL := help

# Use the project virtualenv when present, otherwise the shared orchestration
# interpreter that already contains every runtime + test dependency.
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,/home/Aria/Documents/projects/.orchestration/venv/bin/python)
PIP_CACHE ?= /home/Aria/Documents/projects/.orchestration/pip-cache
NPM_CACHE ?= /home/Aria/Documents/projects/.orchestration/npm-cache
UVICORN := $(PYTHON) -m uvicorn
APP := zkp_auth.api.main:app

.PHONY: help install install-python install-web venv test test-python test-web lint typecheck run web-dev docker-up docker-down clean

help:
	@echo "Targets:"
	@echo "  make install     Create .venv (if missing), install Python + web dependencies"
	@echo "  make test        Run the Python suite and the Vitest suite"
	@echo "  make lint        Run ruff and the TypeScript type checker"
	@echo "  make typecheck   Run tsc --noEmit in web/"
	@echo "  make run         Start the API with uvicorn (HOST/PORT env, defaults 127.0.0.1:8000)"
	@echo "  make web-dev     Start the Vite dev server"
	@echo "  make clean       Remove build/test artifacts (never .env)"

install: install-python install-web

venv:
	@test -x .venv/bin/python || python3 -m venv .venv

install-python: venv
	PIP_CACHE_DIR=$(PIP_CACHE) .venv/bin/python -m pip install --upgrade pip
	PIP_CACHE_DIR=$(PIP_CACHE) .venv/bin/python -m pip install -e ".[dev]"

install-web:
	cd web && npm install --no-audit --no-fund --cache $(NPM_CACHE)

test: test-python test-web

test-python:
	$(PYTHON) -m pytest -q

test-web:
	cd web && npm run test

lint:
	$(PYTHON) -m ruff check src tests scripts
	cd web && npx tsc --noEmit

typecheck:
	cd web && npx tsc --noEmit

run:
	$(UVICORN) $(APP) --app-dir src --host $${HOST:-127.0.0.1} --port $${PORT:-8000}

web-dev:
	cd web && npm run dev

docker-up:
	docker compose up --build

docker-down:
	docker compose down -v

clean:
	rm -rf .pytest_cache .ruff_cache web/dist web/coverage .coverage
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
