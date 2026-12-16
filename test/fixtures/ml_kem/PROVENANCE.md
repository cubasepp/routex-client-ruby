# Fixture provenance

The ML-KEM-768 vectors in this directory are copied from
[`yaxitech/routex-client-lua`](https://github.com/yaxitech/routex-client-lua),
`tests/data/` (MIT licensed), which in turn collected them from:

- `ml-kem-768-acvp.json` -- NIST ACVP-Server (keyGen, encapsulation,
  decapsulation and the FIPS 203 section 7.2/7.3 input checks)
- `ml-kem-768-cctv.json` -- C2SP CCTV (`strcmp`, `unluckysample`, `modulus`)
- `ml-kem-768-rustcrypto.json` -- RustCrypto `ml-kem` 0.3.3, plus the CCTV
  accumulated test reduced to 100 iterations

Each file names its exact upstream source in its `source` field.
