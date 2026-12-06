test:
	python3 -m pytest -q tests
run:
	rm -rf /tmp/secretscan-demo && mkdir -p /tmp/secretscan-demo
	python3 -m secretscan.demo /tmp/secretscan-demo
	python3 -m secretscan.cli /tmp/secretscan-demo || true
