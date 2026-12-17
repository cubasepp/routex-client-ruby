# Fixture provenance

`v2-reference.json` holds the two ChaChaBox V2 fixtures from
[`yaxitech/routex-client-lua`](https://github.com/yaxitech/routex-client-lua)
`tests/chacha_box_ietf_spec.lua` (MIT licensed): boxes sealed by YAXI's
reference implementation, with the 96-byte secret key
(`x25519_secret || ml_kem_seed`) that opens them. The exact upstream revision
is in the file's `source` field.
