PYTHON ?= python3

.PHONY: install test bench demo lint

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

bench:
	$(PYTHON) -m leakbench.run --out results/

demo:
	$(PYTHON) -m demo

lint:
	$(PYTHON) -m ruff check src tests leakbench demo
