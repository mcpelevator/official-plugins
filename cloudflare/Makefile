.PHONY: build test
build:
	cd .. && ./pack cloudflare

test:
	cd .. && python3 -m unittest discover -s cloudflare/tests -v
