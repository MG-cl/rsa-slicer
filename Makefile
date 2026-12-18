.PHONY: test test-fast install pipx-install uninstall clean

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
PIPX ?= pipx

test:
	$(PYTEST) -v

test-fast:
	$(PYTEST) -v --durations=10

install:
	$(PYTHON) -m pip install --no-build-isolation --no-deps -e .

pipx-install:
	$(PIPX) install --force -e .

uninstall:
	$(PIPX) uninstall rsa-slicer || true

clean:
	rm -rf .pytest_cache __pycache__ *.egg-info build dist
	find rsa_slicer tests -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find rsa_slicer tests -type f -name "*.pyc" -delete 2>/dev/null || true
