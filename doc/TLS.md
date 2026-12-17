# ArmorTLS & Security Architecture

Zigdrop replaces OpenSSL/`opssl` with **ArmorTLS**, a pure-Zig cryptographic and TLS stack in `zig/src/crypto/` and `zig/src/proto/`.

## Capabilities

- **TLS 1.3 & TLS 1.2**: Client and server state machines (`tls_client.zig`, `tls_server.zig`, `tls12_client.zig`, `tls12_server.zig`) with key schedule, session resumption tickets, 0-RTT replay guard (`ReplayGuard`), and HelloRetryRequest handling.
- **Post-Quantum Hybrid Key Exchange**: `X25519MLKEM768` and `X-Wing` hybrid KEMs (`xwing.zig`, `kx.zig`) alongside X25519 and ECDHE P-256.
- **Encrypted ClientHello (ECH) & HPKE**: `hpke.zig` and `ech_seal.zig` for encrypted SNI/handshake protection.
- **PKI Verification**: Pure-Zig ASN.1 / X.509 parser and chain verifier (`x509.zig`, `x509_verify.zig`), ECDSA P-256 / RSA / ML-DSA / SLH-DSA signatures, OCSP stapling (`ocsp.zig`), Signed Certificate Timestamps (`sct.zig`), and CRL checks (`crl.zig`).
- **DNS-over-TLS (DoT)**: Encrypted DNS resolution on port 853 (`net/dns.zig` + `ssl` / `network.dns_dot_*`).

## Generating Certificates

Self-signed certificates for IRC/DCC/WebUI TLS can be created either via OpenSSL CLI using [`ssl.conf`](../ssl.conf) or programmatically using `proto/x509_selfsign.zig`:

```sh
openssl req -new -x509 -nodes -days 365 -config ssl.conf -keyout eggdrop.key -out eggdrop.crt
```

Enable in `.toml`:

```toml
[ssl]
ssl_certificate = "eggdrop.crt"
ssl_privatekey  = "eggdrop.key"
ssl_protocols   = "TLSv1.2 TLSv1.3"
ssl_verify_server = 1
```
