PYTHON ?= python3
PYTHONPATH := src

.PHONY: test qualify benchmark site security sbom compliance drills arch-check check clean

test:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -v -s tests -p "test_*.py"

qualify:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli qualify --output-dir artifacts --site-dir site

benchmark:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli benchmark --output artifacts/benchmarks.json

site: qualify

security:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli security

sbom:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli sbom

compliance:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli compliance

drills:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli drills

arch-check:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest -v tests/test_architecture_boundaries.py tests/test_runtime_and_cli.py tests/test_server_and_benchmarks.py

check: test qualify benchmark security sbom compliance
	$(PYTHON) factory/integrate.py --verify-only
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli verify --site-dir site --artifacts-dir artifacts

clean:
	rm -rf .pytest_cache artifacts/*.tmp
