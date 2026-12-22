# Enclave builder

The enclave builder provides the source and tooling for composing and verifying
reproducible enclave builds. This repository includes the builder library,
`remote-build-helper`, the optional `prepare-components` publisher, component
recipes, templates, and TAP framer. It can be built and tested without a platform
checkout or cloud credentials.

## Build and test

Install the Rust toolchain pinned in `rust-toolchain.toml`, a C toolchain, libclang and
OpenSSL 3.5 or newer development libraries. The standalone structural checks need Python 3.9+
and the certificate integration test needs OpenSSL. An initial dependency fetch
requires access to the public Rust and Git dependencies.

From the repository root:

```sh
python3 -B tests/test_standalone.py
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo build --locked --all-features --bins
cargo test --locked --manifest-path src/tap-framer/Cargo.toml
```

Alternatively, `bash tests/check-standalone.sh` copies the tree to a temporary
directory, verifies the isolated Cargo workspace and runs the checks above. It
also runs TAP clippy and tests on Linux. Set `CARGO_TARGET_DIR` to reuse a build
cache and `CARGO_NET_OFFLINE=true` when dependencies have already been fetched.
The TAP crate has its own lockfile and is not included in the root Cargo tests.
The `s3-components` feature enables S3 support and the `prepare-components`
publisher. Publishing is an explicit operation, not part of the test script.

Some Docker, EIF, provider, and live attestation tests are ignored and need their
documented fixtures and environment. Ordinary tests do not demonstrate a live
Nitro reproduction or deployment.

## Remote build exit status

`remote-build-helper` exits with **42** only when Locksmith preflight reads
the V2 tag and the selected runtime does not support `hybrid-openpgp-v1`.
This check takes precedence over validating the rest of the bundle, the
policy and the encrypted secrets.
Callers can use `enclave_builder::UNSUPPORTED_BUNDLE_PROFILE_EXIT` to recognize
this refusal without parsing logs. Other failures, including missing or
invalid artifacts, exit with 1. Success exits with 0.

## Repository layout

- `src/`: builder library and command-line helpers
- `src/tap-framer/`: host/enclave transport, with its own manifest and lockfile
- `containerfiles/`: component recipes
- `templates/`: EIF, runtime, and certificate-publication templates
- `tests/`: standalone checks, integration tests, and compatibility fixtures
- `LICENSE` and `LICENSES/`: licensing information

See [TAP framer](src/tap-framer/README.md) for standalone build and digest
verification instructions. Component recipes retain historical build-context
paths, so use this repository root as the build context.

## Source layouts and verification

The `builder-layout-v1` marker contains `1` followed by a newline. The builder
supports the following selected source layouts for verification:

| Selected source | Templates | Recipes and TAP source |
| --- | --- | --- |
| Historical platform without marker | `src/enclave-builder/templates` | Platform `containerfiles/` and `src/tap-framer/` |
| Platform with bundled builder | `src/enclave-builder/templates` | Under `src/enclave-builder/` |
| Standalone builder | `templates/` | Root `containerfiles/` and `src/tap-framer/` |

Historical template-local TAP and inline recipes remain supported. A present
invalid marker or a missing selected bundled input is an error rather than a
fallback to unrelated inputs. `prepare-components` selects the layout from the
pinned Git commit and rejects dirty selected inputs.

Verification must use the source archive and framework revision recorded in the
manifest, including for historical deployments. Preserve those archives and do
not rewrite old manifests. Relocating source alone does not establish equal PCRs:
measured revision metadata can change even when recipe bytes do not.

The archive resolver can try the configured GitHub `CautionHosting/enclave-builder`
mirror after the canonical source. Publishing the required commits to that mirror
and confirming their archives are accessible is a prerequisite to relying on this
fallback. The mirror has not yet been created, so its availability must not be
assumed. Preserve canonical and historical archives independently of the mirror.

Standalone builder archives require Caution CLI 0.2.5 or newer from
[public/cli](https://git.caution.co/public/cli). If verification fails with an
older CLI, upgrade from that repository and retry the same `caution verify`
command with `--no-cache`, retaining the manifest's framework pin and PCR checks.

For Locksmith builds, the manifest's `locksmith_commit` takes precedence over
`LOCKSMITH_COMMIT` and the builder default. Only full revisions listed in
`supports_hybrid_bundles` qualify for new V2 deployments.

The builder default applies to every new Locksmith deployment, for V1 and V2
bundles alike. To reproduce one, use a CLI whose builder lists the recorded
Locksmith revision in `select_toolchain`: Caution CLI 0.2.8 or newer for the
current default. This function selects Rust 1.91.1 for current and earlier V2
revisions in standalone recipes and composed EIF builds, also for revisions that
new V2 deployments no longer use. Other revisions and inline templates keep the
selected framework's original compiler.
