# TAP framer

TAP framer preserves Ethernet packet boundaries over the host/enclave vsock
connection. From the enclave-builder repository root, run the Rust tests with:

```sh
cargo test --locked --manifest-path src/tap-framer/Cargo.toml
```

On a Linux/amd64 host with Docker and Buildx, build and verify the exported
binary from the repository root:

```sh
docker buildx build --platform linux/amd64 \
  -f containerfiles/Containerfile.tap-framer --target tap-framer-export \
  --output type=local,dest=out/tap-framer .
printf '%s  %s\n' "$(cat src/tap-framer/host.sha256)" out/tap-framer/tap-framer | sha256sum -c -
```

`host.sha256` pins the binary accepted by host bootstrap. Update it only after
independently rebuilding and reviewing intentional helper changes, never from a
builder-provided checksum alone. Host and enclave framing protocols must match.
