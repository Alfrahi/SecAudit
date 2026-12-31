# Network-evidence test fixtures (synthetic)

Throwaway PKI material generated for the controlled local HTTP/TLS scenarios in
`tests/test_network_evidence.py`. Nothing here is a real credential; every key
was generated for this directory and is only ever served over loopback by the
test suite itself.

| File | Scenario |
|---|---|
| `ca.pem` / `ca.key` | synthetic test CA the test client pins/trusts |
| `server-valid.pem` / `.key` | cert for `localhost` + `127.0.0.1`/`::1` signed by the CA (valid chain) |
| `server-mismatch.pem` / `.key` | CA-signed cert whose SAN names `other.example.test` only (hostname mismatch when reached as `localhost`) |
| `server-expired.pem` / `.key` | CA-signed cert that expired 2024-02-01 |
| `server-selfsigned.pem` / `.key` | self-signed `localhost` cert (untrusted chain) |

Regenerate with `openssl` if a client rejects the RSA keys (all five keys
are 2048-bit); keep every
file synthetic and never commit production material here.
