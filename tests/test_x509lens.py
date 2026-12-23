"""Tests for x509lens. Fixtures are throwaway example.com certificates
with fixed validity dates; "now" is injected wherever it matters."""

import datetime
import hashlib
import json
import subprocess
import sys

import pytest

from x509lens import analyze_chain, parse_certificate, parse_csr, parse_pem_blocks
from x509lens.asn1 import DerError, parse as der_parse
from x509lens.cli import load_items, main

from tests.fixtures import (
    CHAIN_PEM,
    CSR_PEM,
    EC_CSR_PEM,
    EC_LEAF_PEM,
    EC_ROOT_PEM,
    ED25519_PEM,
    EXPIRED_PEM,
    FUTURE_PEM,
    INTERMEDIATE_PEM,
    LEAF_PEM,
    ROOT_PEM,
    WEAK_PEM,
)

NOW = datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc)


def cert(pem):
    return parse_certificate(parse_pem_blocks(pem)[0].der)


# -- parsing ---------------------------------------------------------------


def test_leaf_fields():
    leaf = cert(LEAF_PEM)
    assert leaf.version == 3
    assert leaf.serial == 0x2001
    assert leaf.serial_hex == "20:01"
    assert leaf.common_name == "example.com"
    assert ("O", "Example Inc") in leaf.subject
    assert ("C", "US") in leaf.subject
    assert leaf.issuer[-1] == ("CN", "Example Issuing CA")
    assert leaf.signature_algorithm == "sha256WithRSAEncryption"
    assert leaf.not_before == datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    assert leaf.not_after == datetime.datetime(2027, 6, 1, tzinfo=datetime.timezone.utc)
    assert not leaf.is_ca
    assert not leaf.self_issued


def test_leaf_sans_and_usages():
    leaf = cert(LEAF_PEM)
    assert leaf.dns_names == ["example.com", "www.example.com", "*.api.example.com"]
    assert leaf.ip_addresses == ["93.184.216.34", "2001:db8::1"]
    assert ("email", "admin@example.com") in leaf.sans
    assert ("URI", "https://example.com/") in leaf.sans
    assert leaf.key_usage == ["digitalSignature", "keyEncipherment"]
    assert leaf.ext_key_usage == ["serverAuth", "clientAuth"]
    assert leaf.basic_constraints == {"ca": False, "path_length": None}


def test_leaf_extensions_aia_crl_policies():
    leaf = cert(LEAF_PEM)
    by_name = {e.name: e for e in leaf.extensions}
    aia = by_name["authorityInfoAccess"].value
    assert {"method": "OCSP", "location": "http://ocsp.example.com/"} in aia
    assert by_name["crlDistributionPoints"].value == [
        "http://crl.example.com/issuing.crl"
    ]
    assert by_name["certificatePolicies"].value == ["1.2.3.4.1"]
    assert by_name["subjectKeyIdentifier"].value.count(":") == 19  # 20 bytes
    assert by_name["authorityKeyIdentifier"].value["key_id"]
    assert by_name["basicConstraints"].critical is True
    assert by_name["subjectAltName"].critical is False


def test_public_keys():
    assert cert(LEAF_PEM).public_key.describe() == "RSA 2048-bit"
    assert cert(LEAF_PEM).public_key.exponent == 65537
    ec_leaf = cert(EC_LEAF_PEM)
    assert ec_leaf.public_key.algorithm == "EC"
    assert "P-256" in ec_leaf.public_key.curve
    assert "P-384" in cert(EC_ROOT_PEM).public_key.curve
    assert cert(ED25519_PEM).public_key.describe() == "Ed25519"
    assert cert(WEAK_PEM).public_key.bits == 1024


def test_fingerprints_match_hashlib():
    leaf = cert(LEAF_PEM)
    der = parse_pem_blocks(LEAF_PEM)[0].der
    expected = hashlib.sha256(der).hexdigest().upper()
    assert leaf.fingerprint_sha256.replace(":", "") == expected
    assert leaf.fingerprint_sha1.replace(":", "") == hashlib.sha1(der).hexdigest().upper()


def test_ca_flags_and_pathlen():
    root, inter = cert(ROOT_PEM), cert(INTERMEDIATE_PEM)
    assert root.is_ca and root.basic_constraints["path_length"] == 1
    assert inter.is_ca and inter.basic_constraints["path_length"] == 0
    assert root.self_issued
    assert "keyCertSign" in root.key_usage


# -- status / warnings -----------------------------------------------------


def test_status_and_days():
    leaf = cert(LEAF_PEM)
    assert leaf.status(NOW) == "valid"
    assert leaf.days_remaining(NOW) == 160
    assert cert(EXPIRED_PEM).status(NOW) == "expired"
    assert cert(FUTURE_PEM).status(NOW) == "not-yet-valid"


def test_warnings():
    assert any("expired" in w for w in cert(EXPIRED_PEM).warnings(NOW))
    assert any("not valid until" in w for w in cert(FUTURE_PEM).warnings(NOW))
    weak = cert(WEAK_PEM).warnings(NOW)
    assert any("1024 bits" in w for w in weak)
    assert any("no subjectAltName" in w for w in weak)
    assert any("825" in w for w in weak)
    assert any("wildcard" in w for w in cert(LEAF_PEM).warnings(NOW))
    soon = datetime.datetime(2027, 5, 20, tzinfo=datetime.timezone.utc)
    assert any("expires in 12 days" in w for w in cert(LEAF_PEM).warnings(soon))


def test_sha1_signature_warning_via_oid_patch():
    # Modern cryptography refuses to sign with SHA-1, so patch the
    # sha256WithRSAEncryption OID (…1.1.11) to sha1WithRSAEncryption (…1.1.5)
    # in both places it occurs; parsing/warning logic is what we test.
    der = bytearray(parse_pem_blocks(WEAK_PEM)[0].der)
    oid = bytes.fromhex("06092a864886f70d01010b")
    assert der.count(oid) == 2
    patched = bytes(der).replace(oid, bytes.fromhex("06092a864886f70d010105"))
    weak = parse_certificate(patched)
    assert weak.signature_algorithm == "sha1WithRSAEncryption"
    assert any("SHA-1" in w for w in weak.warnings(NOW))


# -- hostname matching -----------------------------------------------------


@pytest.mark.parametrize(
    "host,expected",
    [
        ("example.com", True),
        ("www.example.com", True),
        ("WWW.EXAMPLE.COM", True),
        ("x.api.example.com", True),       # wildcard, one label
        ("api.example.com", False),        # wildcard does not cover bare
        ("a.b.api.example.com", False),    # wildcard does not cover deeper
        ("badexample.com", False),
        ("example.com.evil.com", False),
        ("93.184.216.34", True),           # IP SAN
        ("2001:db8::1", True),             # IPv6 SAN
        ("93.184.216.35", False),
    ],
)
def test_hostname_matching(host, expected):
    matched, _via = cert(LEAF_PEM).matches_hostname(host)
    assert matched is expected


def test_hostname_cn_fallback_only_without_san():
    weak = cert(WEAK_PEM)  # CN=weak.example.com, no SAN
    matched, via = weak.matches_hostname("weak.example.com")
    assert matched and "CN" in via
    assert not cert(LEAF_PEM).matches_hostname("example.org")[0]


# -- signature verification ------------------------------------------------


def test_rsa_chain_verifies():
    chain = analyze_chain([cert(p) for p in (LEAF_PEM, INTERMEDIATE_PEM, ROOT_PEM)])
    assert [e["cert"].common_name for e in chain] == [
        "example.com",
        "Example Issuing CA",
        "Example Root CA",
    ]
    assert all(e["signature_valid"] is True for e in chain)
    assert any("root included" in n for n in chain[-1]["notes"])


def test_chain_reorders_shuffled_bundle():
    chain = analyze_chain([cert(p) for p in (ROOT_PEM, LEAF_PEM, INTERMEDIATE_PEM)])
    assert chain[0]["cert"].common_name == "example.com"
    assert chain[-1]["cert"].common_name == "Example Root CA"


def test_chain_missing_issuer():
    chain = analyze_chain([cert(LEAF_PEM), cert(ROOT_PEM)])
    leaf_entry = chain[0]
    assert leaf_entry["issuer_cert"] is None
    assert leaf_entry["signature_valid"] is None
    assert any("not in bundle" in n for n in leaf_entry["notes"])


def test_tampered_certificate_fails_verification():
    der = bytearray(parse_pem_blocks(LEAF_PEM)[0].der)
    der[-10] ^= 0xFF  # flip a signature byte
    tampered = parse_certificate(bytes(der))
    assert tampered.verify_signature_from(cert(INTERMEDIATE_PEM)) is False


def test_wrong_issuer_fails_verification():
    assert cert(LEAF_PEM).verify_signature_from(cert(ROOT_PEM)) is False


def test_ecdsa_verification():
    ec_root, ec_leaf = cert(EC_ROOT_PEM), cert(EC_LEAF_PEM)
    assert ec_leaf.signature_algorithm == "ecdsa-with-SHA384"
    assert ec_leaf.verify_signature_from(ec_root) is True
    assert ec_root.verify_signature_from(ec_root) is True


def test_ed25519_verification():
    ed = cert(ED25519_PEM)
    assert ed.signature_algorithm == "Ed25519"
    assert ed.self_issued
    assert ed.verify_signature_from(ed) is True
    der = bytearray(parse_pem_blocks(ED25519_PEM)[0].der)
    der[-5] ^= 0x01
    assert parse_certificate(bytes(der)).verify_signature_from(ed) is False


# -- CSR -------------------------------------------------------------------


def test_csr_parsing_and_self_signature():
    csr = parse_csr(parse_pem_blocks(CSR_PEM)[0].der)
    assert csr.sans == [("DNS", "example.com"), ("DNS", "www.example.com")]
    assert csr.public_key.describe() == "RSA 2048-bit"
    assert csr.verify_self_signature() is True
    assert csr.has_challenge_password is False


def test_ec_csr():
    csr = parse_csr(parse_pem_blocks(EC_CSR_PEM)[0].der)
    assert "P-256" in csr.public_key.curve
    assert csr.signature_algorithm == "ecdsa-with-SHA256"
    assert csr.verify_self_signature() is True


def test_tampered_csr_fails():
    der = bytearray(parse_pem_blocks(CSR_PEM)[0].der)
    der[-20] ^= 0xFF
    assert parse_csr(bytes(der)).verify_self_signature() is False


# -- input handling --------------------------------------------------------


def test_pem_bundle_and_private_key_note():
    items = load_items(CHAIN_PEM.encode(), "test")
    assert len(items) == 3
    fake_key = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MAA=\n-----END PRIVATE KEY-----\n"
    )
    items = load_items((LEAF_PEM + fake_key).encode(), "test")
    assert len(items) == 2
    assert "private key" in items[1]


def test_der_input():
    der = parse_pem_blocks(LEAF_PEM)[0].der
    items = load_items(der, "test.der")
    assert items[0].common_name == "example.com"


def test_garbage_input_raises():
    with pytest.raises(DerError):
        load_items(b"hello, this is not a certificate", "x")
    with pytest.raises(DerError):
        der_parse(b"\x30\x03\x02\x01")  # truncated
    with pytest.raises(DerError):
        der_parse(b"\x30\x80\x00\x00")  # indefinite length is not DER


def test_utc_time_century_rule():
    from x509lens.asn1 import Node, TAG_UTC_TIME

    def utc(text):
        return Node(0, False, TAG_UTC_TIME, text.encode(), b"").as_time()

    assert utc("491231235959Z").year == 2049
    assert utc("500101000000Z").year == 1950
    assert utc("260101000000+0700").hour == 17  # converted to UTC, previous day
    assert utc("260101000000+0700").day == 31


# -- CLI -------------------------------------------------------------------


def test_cli_text_and_brief(tmp_path, capsys):
    path = tmp_path / "leaf.pem"
    path.write_text(LEAF_PEM)
    assert main([str(path)]) == 0
    out = capsys.readouterr().out
    assert "CN=example.com" in out
    assert "DNS:www.example.com" in out
    assert "SHA-256" in out
    assert main([str(path), "--brief"]) == 0
    assert "example.com" in capsys.readouterr().out


def test_cli_json(tmp_path, capsys):
    path = tmp_path / "chain.pem"
    path.write_text(CHAIN_PEM)
    assert main([str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["certificates"]) == 3
    assert payload["certificates"][0]["subject"]["CN"] == "example.com"
    assert payload["chain"][0]["signature_valid"] is True
    assert payload["check_failures"] == []


def test_cli_check_gates(tmp_path, capsys):
    expired = tmp_path / "expired.pem"
    expired.write_text(EXPIRED_PEM)
    assert main([str(expired), "--check"]) == 1
    leaf = tmp_path / "leaf.pem"
    leaf.write_text(LEAF_PEM)
    assert main([str(leaf), "--check"]) == 0
    assert main([str(leaf), "--check-host", "www.example.com"]) == 0
    assert main([str(leaf), "--check-host", "nope.example.org"]) == 1
    # Leaf expires 2027-06-01; a huge window must trip, a tiny one must not
    # (relative to whenever the test runs before that date).
    assert main([str(leaf), "--expires-within", "100000"]) == 1
    capsys.readouterr()


def test_cli_bad_file_exit_2(tmp_path, capsys):
    path = tmp_path / "nope.pem"
    path.write_text("not a cert")
    assert main([str(path)]) == 2
    assert main([str(tmp_path / "missing.pem")]) == 2
    capsys.readouterr()


def test_cli_stdin(monkeypatch, capsys):
    import io

    monkeypatch.setattr(
        sys, "stdin", io.TextIOWrapper(io.BytesIO(LEAF_PEM.encode()))
    )
    assert main(["-"]) == 0
    assert "example.com" in capsys.readouterr().out


def test_subprocess_entrypoint(tmp_path):
    path = tmp_path / "leaf.pem"
    path.write_text(LEAF_PEM)
    result = subprocess.run(
        [sys.executable, "-m", "x509lens", str(path), "--brief"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": "src", "PATH": "/usr/bin:/bin"},
    )
    assert result.returncode == 0
    assert "example.com" in result.stdout


def test_host_fetch_against_local_tls_server(tmp_path, capsys):
    """--host against a real (local) TLS server with an openssl-made cert."""
    import shutil
    import socket
    import ssl
    import threading

    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key_path), "-out", str(cert_path), "-days", "30",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
        check=True, capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True):
                pass
        except ssl.SSLError:
            pass
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert main(["--host", "127.0.0.1:%d" % port, "--servername", "localhost",
                 "--check-host", "localhost", "--brief"]) == 0
    assert "localhost" in capsys.readouterr().out
    thread.join(timeout=5)
