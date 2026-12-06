test:
	python3 -m pytest -q tests
run:
	python3 -m waf.evaluate --rules rules/mini-waf.conf --evasions
docker-prep:
	cp rules/mini-waf.conf docker/mini-waf.conf
live: docker-prep
	cd docker && docker compose up -d --build && sleep 5
	python3 -m waf.evaluate --live http://localhost:8080
