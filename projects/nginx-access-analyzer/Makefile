test:
	python3 -m pytest -q tests
gen:
	python3 -m nginx_analyzer.generate sample.log
run: gen
	python3 -m nginx_analyzer.cli sample.log --out report.md
	@cat report.md
