# Everything builds in Docker; the host needs no Rust toolchain.

IMAGE ?= ghcr.io/bmurray/valkey-oidc:dev
MODULE_IMAGE ?= ghcr.io/bmurray/valkey-oidc-module:dev

.PHONY: test dist image integration clean

# rustfmt, clippy and the unit tests (the Dockerfile's build stage).
test:
	docker build --progress=plain --target build .

# dist/libvalkey_oidc.so and dist/mint (the integration test's token tool).
dist:
	docker build --target dist --output type=local,dest=dist .

# The Valkey image with the module, and the init-container image.
image:
	docker build -t $(IMAGE) .
	docker build -f Dockerfile.module -t $(MODULE_IMAGE) .

# Valkey with the module against a local HTTPS issuer.
integration: dist image
	hack/integration.sh $(IMAGE) dist/mint

clean:
	rm -rf dist
