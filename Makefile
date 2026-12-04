# Everything builds in Docker; the host needs no Rust toolchain.

IMAGE ?= ghcr.io/bmurray/valkey-oidc-module:dev

.PHONY: test dist image integration clean

# rustfmt, clippy and the unit tests (the Dockerfile's build stage).
test:
	docker build --progress=plain --target build .

# dist/libvalkey_oidc.so and dist/mint (the integration test's token tool).
dist:
	docker build --target dist --output type=local,dest=dist .

# The init-container image (the only image this repo builds).
image:
	docker build -t $(IMAGE) .

# A stock Valkey image, given the module by the init-container image, against
# a local HTTPS issuer.
integration: dist image
	hack/integration.sh $(IMAGE) dist/mint

clean:
	rm -rf dist
