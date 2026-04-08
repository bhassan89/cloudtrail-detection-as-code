VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: setup lint test

setup:
	python3 -m venv $(VENV)
	$(BIN)/pip install -e '.[dev]'

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

test: lint
	$(BIN)/pytest
