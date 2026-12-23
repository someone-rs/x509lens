# x509lens

[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)

**Explain an X.509 certificate or CSR in plain English** — subject, issuer,
SANs, expiry countdown, key, fingerprints, and chain signatures verified —
without remembering the OpenSSL incantation.

Everyone knows this command exists; nobody remembers it exactly:

```bash
openssl x509 -in cert.pem -text -noout   # 90 lines, half of it hex dumps
```

x509lens gives you the answer instead:

```console
$ x509lens cert.pem
Certificate (leaf, v3)
  Subject     C=US, O=Example Inc, CN=example.com
  Issuer      C=US, O=Example Inc, CN=Example Issuing CA
  Valid       2026-01-01 00:00:00 UTC → 2027-06-01 00:00:00 UTC  (valid, 159 days left)
  SANs        DNS:example.com, DNS:www.example.com, DNS:*.api.example.com, IP:93.184.216.34, IP:2001:db8::1, email:admin@example.com, URI:https://example.com/
  Public key  RSA 2048-bit
  Signature   sha256WithRSAEncryption
  Key usage   digitalSignature, keyEncipherment
  Ext usage   serverAuth, clientAuth
  Basic constr. CA:FALSE
  AIA         OCSP: http://ocsp.example.com/
  AIA         caIssuers: http://ca.example.com/issuing.crt
  CRL         http://crl.example.com/issuing.crl
  Serial      20:01
  SHA-256     1E:95:08:8F:B0:83:E5:1B:9E:9B:24:54:58:39:D8:1C:AC:F3:26:93:39:EE:D8:C5:D8:FE:D5:7C:A4:1A:E0:35
  ⚠ wildcard SAN *.api.example.com covers one label only (not the bare domain, not deeper subdomains)
```

Stdlib-only Python: it contains its own ASN.1 DER parser and pure-Python
signature verification (RSA PKCS#1 v1.5, ECDSA over the NIST curves +
secp256k1, Ed25519), so it works anywhere Python does — no OpenSSL binary,
no `cryptography` wheel.

## Install

```bash
pip install x509lens
# or, from a checkout:
pip install .
```

## Usage

```bash
x509lens cert.pem                    # one certificate
x509lens fullchain.pem               # bundle: every cert + chain analysis
x509lens request.csr                 # PKCS#10 CSR, self-signature verified
x509lens cert.der                    # DER binary auto-detected
cat cert.pem | x509lens              # stdin
x509lens --host example.com          # fetch what a live TLS server presents
x509lens --host example.com:8443 --servername other.example.com
```

A bundle gets a chain report — certs are reordered leaf → root and every
signature is actually verified against its issuer in the bundle:

```console
Chain (leaf → root):
  1. example.com — ✓ signature verifies
  2. Example Issuing CA — ✓ signature verifies
  3. Example Root CA — ✓ signature verifies
     ⚠ self-signed (root)
     ⚠ root included in bundle — servers should not send the root
```

Missing intermediates, issuers that aren't marked `CA:TRUE`, and signatures
that don't verify are called out the same way.

### CI gates (exit codes 0 / 1 / 2)

```bash
x509lens cert.pem --check                       # expired / not-yet-valid / bad chain sig
x509lens cert.pem --expires-within 30           # renewal alarm
x509lens cert.pem --check-host www.example.com  # RFC 6125 hostname match
x509lens --host example.com --expires-within 14 # live server, same gates
```

`--check-host` understands wildcard rules (`*.api.example.com` matches
`x.api.example.com`, not `api.example.com`, not `a.b.api.example.com`),
IP SANs (v4 and v6), and only falls back to the CN when there is no SAN
at all — with a warning, because browsers stopped accepting that in 2017.

### Warnings you actually want

- expired / not-yet-valid / expiring within 30 days
- SHA-1 or MD5 signature hash
- RSA key under 2048 bits
- no `subjectAltName` (CN-only — browsers reject it)
- leaf validity over 825 days (the CA/Browser Forum cap for public TLS)
- wildcard SAN scope reminder
- root certificate included in a server bundle
- `PRIVATE KEY` blocks in the input are noted, never inspected or printed

### Output formats

```bash
x509lens fullchain.pem --brief   # one line per certificate
x509lens cert.pem --json         # everything, machine-readable
```

```console
$ x509lens fullchain.pem --brief
leaf  example.com  expires 2027-06-01 (valid, 159 days left)  RSA 2048-bit
CA    Example Issuing CA  expires 2030-01-01 (valid, 1104 days left (3.0 years))  RSA 2048-bit
CA    Example Root CA  expires 2035-01-01 (valid, 2930 days left (8.0 years))  RSA 2048-bit
```

## Library use

```python
from x509lens import parse_pem_blocks, parse_certificate, analyze_chain

certs = [parse_certificate(b.der) for b in parse_pem_blocks(open("fullchain.pem").read())
         if b.label == "CERTIFICATE"]
leaf = certs[0]
print(leaf.dns_names, leaf.days_remaining(), leaf.fingerprint_sha256)
print(leaf.matches_hostname("www.example.com"))   # (True, 'DNS SAN www.example.com')
for entry in analyze_chain(certs):
    print(entry["cert"].common_name, entry["signature_valid"])
```

## What it parses

Version, serial, signature algorithm (incl. RSASSA-PSS hash), issuer/subject
RDNs (UTF8/Printable/IA5/BMP/Teletex strings), validity (UTCTime with the
RFC 5280 1950/2049 century rule, GeneralizedTime, timezone offsets), public
key (RSA bits + exponent, EC curve, Ed25519/Ed448/X25519/X448, DSA bits),
and the extensions that matter: subject/issuer alt names (DNS, IP, email,
URI, directoryName, registeredID), key usage, extended key usage, basic
constraints + pathlen, subject/authority key identifiers, AIA (OCSP /
caIssuers), CRL distribution points, certificate policies, and embedded
SCT counts. CSRs include requested extensions and challengePassword
presence (the value is never shown).

Honest limits: signature verification covers RSA PKCS#1 v1.5, ECDSA
(P-192/224/256/384/521, secp256k1) and Ed25519; RSASSA-PSS, Ed448 and DSA
signatures report "not checked" instead of guessing. x509lens explains and
verifies signatures — it is not a path validator and does not check
revocation or trust anchors.

## Demo

```bash
./demo/demo.sh   # throwaway example.com certs; private keys were discarded
```

## Tests

```bash
pip install pytest
pytest           # 42 tests: parsing, warnings, hostname rules, RSA/ECDSA/
                 # Ed25519 verification incl. tampering, CSR, CLI gates,
                 # and --host against a local TLS server
```

## License

MIT — see [LICENSE](LICENSE).
