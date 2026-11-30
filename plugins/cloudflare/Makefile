.PHONY: build test
build:
	cd ../.. && ./pack cloudflare

test:
	cd ../.. && uv run --locked python -m unittest discover -s plugins/cloudflare/tests -v
