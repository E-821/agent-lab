test:
	python3 -m pytest -q tests
gen:
	python3 -m dnstunnel.generate sample.csv
run: gen
	python3 -m dnstunnel.detector sample.csv --out flagged.json
