PYTHON ?= python3
PYTHONPATH := src

.PHONY: native test qualify formal nversion benchmark dossier blackbox leaderboard shift doctor site security sbom compliance drills arch-check check clean

native:
	$(MAKE) -C native/gpai_rt_core
	$(MAKE) -C native/gpai_rt_rust
	$(MAKE) -C native/gpai_oif_verifier
	$(MAKE) -C native/gpai_rt_edge

test: native
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -v -s tests -p "test_*.py"

qualify:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli qualify --output-dir artifacts --site-dir site

formal:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli formal --output artifacts/formal_certificate.json

nversion: native
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli nversion --iterations 100000

benchmark: native
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli benchmark --output artifacts/benchmarks.json

dossier:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli dossier --output artifacts/conformity_dossier.json
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli dossier --output artifacts/conformity_dossier.json --verify

blackbox:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli blackbox --output artifacts/flight_recorder_blackbox.tar.gz
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli blackbox --output artifacts/flight_recorder_blackbox.tar.gz --verify

leaderboard:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli leaderboard --output artifacts/leaderboard.json

shift:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli shift --output-dir artifacts/shifts

site: formal benchmark qualify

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

doctor:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli doctor

attest: native
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli attest

redteam: native
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli redteam

evolve:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli evolve --output artifacts/evolution_report.json

check: native formal test nversion attest redteam evolve benchmark leaderboard qualify dossier blackbox security sbom compliance doctor
	$(PYTHON) factory/integrate.py --verify-only
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m gpai.cli verify --site-dir site --artifacts-dir artifacts

clean:
	rm -rf .pytest_cache artifacts/*.tmp
	$(MAKE) -C native/gpai_rt_core clean
	$(MAKE) -C native/gpai_rt_rust clean
	$(MAKE) -C native/gpai_oif_verifier clean
