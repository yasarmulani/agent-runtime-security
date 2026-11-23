# Agent Runtime Security (ARS)
# Developed by: Yasar Mulani
# SPDX-License-Identifier: Apache-2.0

PYTHON ?= python3
export PYTHONPATH := src

.PHONY: help install test test-adversarial lint typecheck check demo demo-phase0 eval

help:
	@echo "make install    - install package with dev dependencies"
	@echo "make test       - run the full test suite"
	@echo "make lint       - ruff lint + format check"
	@echo "make typecheck  - mypy --strict"
	@echo "make check      - lint + typecheck + test (what CI runs)"
	@echo "make test-adversarial - run only the attack tests"
	@echo "make demo       - Phase 1 walkthrough: real policy, attacks blocked, benign work allowed"
	@echo "make demo-phase0 - Phase 0 walkthrough: pipeline guarantees with stand-in stages"
	@echo "make eval       - security evaluation (lands in Phase 3)"

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

test-adversarial:
	$(PYTHON) -m pytest tests/adversarial -v

lint:
	ruff check src tests examples
	ruff format --check src tests examples

typecheck:
	mypy

check: lint typecheck test

demo:
	$(PYTHON) examples/phase1_walkthrough.py

demo-phase0:
	$(PYTHON) examples/phase0_walkthrough.py

eval:
	@echo "Security evaluation is scheduled for Phase 3. See README > Status."
	@exit 1
