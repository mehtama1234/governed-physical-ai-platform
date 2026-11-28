PYTHON ?= python3
PYTHONPATH := src

.PHONY: test qualify site check clean

test:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -v -s tests -p "test_*.py"

qualify:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.qualification.runner --output-dir artifacts --site-dir site

site: qualify

check: test qualify
	$(PYTHON) factory/integrate.py --verify-only
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.qualification.verify_site --site-dir site --artifacts-dir artifacts

clean:
	rm -rf .pytest_cache artifacts/*.tmp
