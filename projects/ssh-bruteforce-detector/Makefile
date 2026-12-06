test:
	python3 -m pytest -q tests
gen:
	python3 -m sshbf.generate sample_auth.log
run: gen
	python3 -m sshbf.detector sample_auth.log --json alerts.json --csv summary.csv
