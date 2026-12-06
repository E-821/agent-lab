test:
	python3 -m pytest -q tests
run:
	python3 -m leaktest.cli run --mitigations none --out results/none.json
compare:
	python3 -m leaktest.cli run --mitigations none --out results/none.json
	python3 -m leaktest.cli run --mitigations input_filter,output_filter,hardened_prompt --out results/mitigated.json --baseline results/none.json
