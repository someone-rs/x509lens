"""Command-line interface for x509lens."""

from __future__ import annotations

import argparse
import datetime
import json
import socket
import ssl
import sys

from . import __version__
from .asn1 import DerError
from .cert import (
    Certificate,
    Csr,
    analyze_chain,
    format_name,
    looks_like_der,
    parse_certificate,
    parse_csr,
    parse_pem_blocks,
)

PRIVATE_KEY_LABELS = {
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
}


def _fmt_moment(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _relative_days(cert, now):
    state = cert.status(now)
    if state == "expired":
        return "EXPIRED %d days ago" % (now - cert.not_after).days
    if state == "not-yet-valid":
        return "NOT YET VALID (starts in %d days)" % (cert.not_before - now).days
    days = cert.days_remaining(now)
    if days >= 365:
        return "valid, %d days left (%.1f years)" % (days, days / 365.25)
    return "valid, %d days left" % days


def render_certificate(cert, now, index=None, total=1):
    lines = []
    title = "Certificate"
    if total > 1:
        title += " %d of %d" % (index, total)
    role = "CA" if cert.is_ca else "leaf"
    if cert.self_issued:
        role += ", self-signed"
    lines.append("%s (%s, v%d)" % (title, role, cert.version))
    lines.append("  Subject     %s" % format_name(cert.subject))
    lines.append("  Issuer      %s" % format_name(cert.issuer))
    lines.append(
        "  Valid       %s → %s  (%s)"
        % (_fmt_moment(cert.not_before), _fmt_moment(cert.not_after),
           _relative_days(cert, now))
    )
    if cert.sans:
        rendered = ", ".join("%s:%s" % (k, v) for k, v in cert.sans)
        lines.append("  SANs        %s" % rendered)
    lines.append(
        "  Public key  %s" % cert.public_key.describe()
    )
    lines.append("  Signature   %s" % cert.signature_algorithm)
    if cert.key_usage:
        lines.append("  Key usage   %s" % ", ".join(cert.key_usage))
    if cert.ext_key_usage:
        lines.append("  Ext usage   %s" % ", ".join(cert.ext_key_usage))
    bc = cert.basic_constraints
    if bc:
        text = "CA:TRUE" if bc.get("ca") else "CA:FALSE"
        if bc.get("path_length") is not None:
            text += ", pathlen:%d" % bc["path_length"]
        lines.append("  Basic constr. %s" % text)
    for ext in cert.extensions:
        if ext.name == "authorityInfoAccess" and ext.value:
            for entry in ext.value:
                lines.append(
                    "  AIA         %s: %s" % (entry["method"], entry["location"])
                )
        elif ext.name == "crlDistributionPoints" and ext.value:
            for url in ext.value:
                lines.append("  CRL         %s" % url)
        elif ext.name == "certificatePolicies" and ext.value:
            lines.append("  Policies    %s" % ", ".join(ext.value))
        elif ext.name == "signedCertificateTimestamps" and ext.value:
            if ext.value.get("count") is not None:
                lines.append(
                    "  SCTs        %d embedded (Certificate Transparency)"
                    % ext.value["count"]
                )
    lines.append("  Serial      %s" % cert.serial_hex)
    lines.append("  SHA-256     %s" % cert.fingerprint_sha256)
    lines.append("  SHA-1       %s" % cert.fingerprint_sha1)
    for warning in cert.warnings(now):
        lines.append("  ⚠ %s" % warning)
    return "\n".join(lines)


def render_csr(csr):
    lines = ["Certificate signing request (PKCS#10)"]
    lines.append("  Subject     %s" % format_name(csr.subject))
    if csr.sans:
        lines.append(
            "  Requested SANs %s"
            % ", ".join("%s:%s" % (k, v) for k, v in csr.sans)
        )
    lines.append("  Public key  %s" % csr.public_key.describe())
    lines.append("  Signature   %s" % csr.signature_algorithm)
    valid = csr.verify_self_signature()
    if valid is True:
        lines.append("  Self-signature ✓ verifies (requester holds the private key)")
    elif valid is False:
        lines.append("  ⚠ Self-signature DOES NOT VERIFY — CSR is corrupt or forged")
    else:
        lines.append("  Self-signature not verifiable by x509lens (algorithm)")
    if csr.has_challenge_password:
        lines.append("  ⚠ Contains a challengePassword attribute (value not shown)")
    lines.append("  SHA-256     %s" % csr.fingerprint_sha256)
    return "\n".join(lines)


def render_chain(chain):
    lines = ["Chain (leaf → root):"]
    for position, entry in enumerate(chain):
        cert = entry["cert"]
        name = cert.common_name or format_name(cert.subject)
        mark = {True: "✓ signature verifies", False: "✗ BAD SIGNATURE",
                None: "? signature not checked"}[entry["signature_valid"]]
        lines.append("  %d. %s — %s" % (position + 1, name, mark))
        for note in entry["notes"]:
            lines.append("     ⚠ %s" % note)
    return "\n".join(lines)


def brief_line(item, now):
    if isinstance(item, Csr):
        name = format_name(item.subject)
        return "CSR  %s  %s" % (name, item.public_key.describe())
    cert = item
    name = cert.common_name or (cert.dns_names[0] if cert.dns_names else "?")
    return "%s  %s  expires %s (%s)  %s" % (
        "CA  " if cert.is_ca else "leaf",
        name,
        cert.not_after.strftime("%Y-%m-%d"),
        _relative_days(cert, now),
        cert.public_key.describe(),
    )


def fetch_host_certificate(host, port, servername, timeout=10):
    """Grab the leaf certificate a TLS server presents (unverified)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=servername or host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        raise DerError(
            "could not fetch certificate from %s:%d (%s)" % (host, port, exc)
        )
    if not der:
        raise DerError("server presented no certificate")
    return der


def load_items(data, source):
    """Bytes -> list of Certificate/Csr/str-note, or raise DerError."""
    blocks = parse_pem_blocks(data)
    items = []
    if blocks:
        for block in blocks:
            if block.label == "CERTIFICATE":
                items.append(parse_certificate(block.der))
            elif block.label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                items.append(parse_csr(block.der))
            elif block.label in PRIVATE_KEY_LABELS:
                items.append(
                    "⚠ %s block present — private key material, not inspected"
                    % block.label
                )
            elif block.label == "PUBLIC KEY":
                items.append("Public key block (SPKI) — use a certificate for context")
            else:
                items.append("Skipped %s block (not a certificate or CSR)" % block.label)
        return items
    if looks_like_der(data):
        # DER: try certificate first, then CSR.
        try:
            return [parse_certificate(data)]
        except DerError:
            return [parse_csr(data)]
    raise DerError(
        "%s: no PEM block found and input is not DER — expected a .pem/.crt/"
        ".cer/.der certificate or CSR" % source
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="x509lens",
        description="Explain an X.509 certificate or CSR in plain English — "
        "subject, issuer, SANs, expiry, key, fingerprints, chain signatures. "
        "No OpenSSL incantations, stdlib-only.",
    )
    parser.add_argument("files", nargs="*", help="PEM/DER files ('-' for stdin)")
    parser.add_argument(
        "--host",
        metavar="HOST[:PORT]",
        help="fetch the certificate a live TLS server presents",
    )
    parser.add_argument("--port", type=int, default=443, help="port for --host (default 443)")
    parser.add_argument(
        "--servername", help="SNI name for --host (default: the host itself)"
    )
    parser.add_argument(
        "--check-host",
        metavar="NAME",
        help="exit 1 unless the leaf certificate is valid for NAME",
    )
    parser.add_argument(
        "--expires-within",
        type=int,
        metavar="DAYS",
        help="exit 1 if any certificate expires within DAYS days",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if any certificate is expired / not yet valid, a chain "
        "signature fails, or a CSR self-signature fails",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--brief", action="store_true", help="one line per certificate/CSR"
    )
    parser.add_argument("--version", action="version", version="x509lens " + __version__)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    now = datetime.datetime.now(datetime.timezone.utc)
    items = []
    sources = []

    try:
        if args.host:
            host, port = args.host, args.port
            if ":" in host and not host.startswith("["):
                maybe_host, _, maybe_port = host.rpartition(":")
                if maybe_port.isdigit():
                    host, port = maybe_host, int(maybe_port)
            der = fetch_host_certificate(host, port, args.servername)
            items.append(parse_certificate(der))
            sources.append("%s:%d" % (host, port))
            if not args.check_host:
                args.check_host = args.servername or host
        files = list(args.files)
        if not files and not args.host:
            if sys.stdin.isatty():
                build_parser().print_help(sys.stderr)
                return 2
            files = ["-"]
        for path in files:
            if path == "-":
                data = sys.stdin.buffer.read()
                source = "stdin"
            else:
                with open(path, "rb") as handle:
                    data = handle.read()
                source = path
            items.extend(load_items(data, source))
            sources.append(source)
    except (DerError, OSError, ssl.SSLError) as exc:
        print("x509lens: %s" % exc, file=sys.stderr)
        return 2

    certificates = [i for i in items if isinstance(i, Certificate)]
    csrs = [i for i in items if isinstance(i, Csr)]
    notes = [i for i in items if isinstance(i, str)]
    chain = analyze_chain(certificates) if len(certificates) > 1 else []

    failures = []
    if args.check or args.expires_within is not None or args.check_host:
        for cert in certificates:
            if args.check and cert.status(now) != "valid":
                failures.append(
                    "%s is %s"
                    % (cert.common_name or format_name(cert.subject), cert.status(now))
                )
            if (
                args.expires_within is not None
                and cert.status(now) == "valid"
                and cert.days_remaining(now) <= args.expires_within
            ):
                failures.append(
                    "%s expires in %d days (within %d)"
                    % (
                        cert.common_name or format_name(cert.subject),
                        cert.days_remaining(now),
                        args.expires_within,
                    )
                )
        if args.check:
            for entry in chain:
                if entry["signature_valid"] is False:
                    failures.append(
                        "chain signature does not verify for %s"
                        % format_name(entry["cert"].subject)
                    )
            for csr in csrs:
                if csr.verify_self_signature() is False:
                    failures.append("CSR self-signature does not verify")
        if args.check_host:
            if not certificates:
                failures.append("no certificate to check hostname against")
            else:
                leaf = chain[0]["cert"] if chain else certificates[0]
                matched, via = leaf.matches_hostname(args.check_host)
                if not matched:
                    failures.append(
                        "hostname %s does not match leaf certificate (%s)"
                        % (args.check_host, via)
                    )

    if args.json:
        payload = {
            "certificates": [c.to_dict(now) for c in certificates],
            "csrs": [c.to_dict() for c in csrs],
            "notes": notes,
        }
        if chain:
            payload["chain"] = [
                {
                    "subject": format_name(e["cert"].subject),
                    "issuer": format_name(e["cert"].issuer),
                    "signature_valid": e["signature_valid"],
                    "notes": e["notes"],
                }
                for e in chain
            ]
        if args.check_host and certificates:
            leaf = chain[0]["cert"] if chain else certificates[0]
            matched, via = leaf.matches_hostname(args.check_host)
            payload["hostname_check"] = {
                "hostname": args.check_host,
                "matches": matched,
                "via": via,
            }
        payload["check_failures"] = failures
        print(json.dumps(payload, indent=2))
    elif args.brief:
        for item in items:
            if isinstance(item, str):
                print(item)
            else:
                print(brief_line(item, now))
    else:
        blocks = []
        cert_index = 0
        for item in items:
            if isinstance(item, Certificate):
                cert_index += 1
                blocks.append(
                    render_certificate(item, now, cert_index, len(certificates))
                )
            elif isinstance(item, Csr):
                blocks.append(render_csr(item))
            else:
                blocks.append(item)
        if chain:
            blocks.append(render_chain(chain))
        if args.check_host and certificates:
            leaf = chain[0]["cert"] if chain else certificates[0]
            matched, via = leaf.matches_hostname(args.check_host)
            blocks.append(
                "Hostname %s: %s (%s)"
                % (args.check_host, "✓ matches" if matched else "✗ NO MATCH", via)
            )
        print("\n\n".join(blocks))

    for failure in failures:
        print("x509lens: check failed: %s" % failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
