VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: setup lint test validate scan

setup:
	python3 -m venv $(VENV)
	$(BIN)/pip install -e '.[dev]'

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

validate:
	$(BIN)/ctdetect validate rules/

test: lint validate
	$(BIN)/pytest

scan:
	$(BIN)/ctdetect scan tests/fixtures --rules rules/ --fail-on none
