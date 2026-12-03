# Go bindings

cgo package for the three algorithms in the `libbitcoinpqc` submodule at `libbitcoinpqc/`. `GenerateKeyPair`, `Sign`, and `Verify` call `bitcoin_pqc_keygen`, `bitcoin_pqc_sign`, and `bitcoin_pqc_verify`. The Go code does not implement ML-DSA or SLH-DSA.

The caller passes key-generation entropy. The C library does not supply randomness, and this package does not read the operating system either. Signing takes no extra seed.

## Build

Build the C library from the repository root. CMake output goes to the parent `build/` directory. Do not configure a build inside the submodule.

```bash
git submodule update --init
make c-lib
cd go
go test ./...
```

`make test-go` does the same thing.

cgo compiles against `libbitcoinpqc/include` and links the static archives `build/lib/libbitcoinpqc.a` and `build/lib/libsecp256k1.a`. The module imports only the standard library, so `go test` does not need a module proxy.

`SECP256K1_SCHNORR` needs 32 bytes of entropy. `ML_DSA_44` and `SLH_DSA_SHA2_128S` need at least 128. For Schnorr, `Sign` and `Verify` take a 32-byte BIP 340 message hash. The other two algorithms sign the raw message.

## Tests

`go test` reads the JSON under `tests/vectors/fixtures/`:

- `secp256k1_bip340_row0.json`
- `ml_dsa_44_golden.json`
- `slh_dsa_sha2_golden_vectors.json`

Those files are the expected public keys and signatures. The Go tests do not keep a second copy.
