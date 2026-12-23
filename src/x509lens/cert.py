"""Parse X.509 certificates and PKCS#10 CSRs into plain dataclasses.

Everything is read from the DER tree built by :mod:`x509lens.asn1` —
no OpenSSL, no ``cryptography`` package, nothing outside the stdlib.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

from . import asn1, verify

# --------------------------------------------------------------------------
# OID name tables
# --------------------------------------------------------------------------

SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "md5", "rsa"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "sha1", "rsa"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "sha224", "rsa"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "sha256", "rsa"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "sha384", "rsa"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "sha512", "rsa"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None, "rsa-pss"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "sha1", "ecdsa"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "sha224", "ecdsa"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "sha256", "ecdsa"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "sha384", "ecdsa"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "sha512", "ecdsa"),
    "1.3.101.112": ("Ed25519", None, "ed25519"),
    "1.3.101.113": ("Ed448", None, "ed448"),
    "1.2.840.10040.4.3": ("dsa-with-sha1", "sha1", "dsa"),
    "2.16.840.1.101.3.4.3.1": ("dsa-with-sha224", "sha224", "dsa"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-sha256", "sha256", "dsa"),
}

PUBLIC_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
}

CURVES = {
    "1.2.840.10045.3.1.1": "P-192 (secp192r1)",
    "1.3.132.0.33": "P-224 (secp224r1)",
    "1.2.840.10045.3.1.7": "P-256 (secp256r1)",
    "1.3.132.0.34": "P-384 (secp384r1)",
    "1.3.132.0.35": "P-521 (secp521r1)",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

RDN_TYPES = {
    "2.5.4.3": "CN",
    "2.5.4.4": "surname",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.17": "postalCode",
    "2.5.4.41": "name",
    "2.5.4.42": "givenName",
    "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
    "1.3.6.1.4.1.311.25.1": "DC",
}

EXTENSIONS = {
    "2.5.29.14": "subjectKeyIdentifier",
    "2.5.29.15": "keyUsage",
    "2.5.29.17": "subjectAltName",
    "2.5.29.18": "issuerAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.30": "nameConstraints",
    "2.5.29.31": "crlDistributionPoints",
    "2.5.29.32": "certificatePolicies",
    "2.5.29.33": "policyMappings",
    "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.36": "policyConstraints",
    "2.5.29.37": "extKeyUsage",
    "2.5.29.46": "freshestCRL",
    "2.5.29.54": "inhibitAnyPolicy",
    "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.5.5.7.1.11": "subjectInfoAccess",
    "1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestamps",
    "2.5.29.20": "crlNumber",
    "2.5.29.24": "invalidityDate",
}

KEY_USAGE_BITS = [
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
]

EXT_KEY_USAGES = {
    "2.5.29.37.0": "anyExtendedKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "1.3.6.1.5.5.7.3.5": "ipsecEndSystem",
    "1.3.6.1.5.5.7.3.6": "ipsecTunnel",
    "1.3.6.1.5.5.7.3.7": "ipsecUser",
    "1.3.6.1.4.1.311.10.3.3": "microsoftCodeSigning",
    "1.3.6.1.4.1.311.20.2.2": "smartCardLogon",
    "1.3.6.1.5.5.8.2.2": "ikeIntermediate",
}

AIA_METHODS = {
    "1.3.6.1.5.5.7.48.1": "OCSP",
    "1.3.6.1.5.5.7.48.2": "caIssuers",
    "1.3.6.1.5.5.7.48.3": "timeStamping",
    "1.3.6.1.5.5.7.48.5": "caRepository",
}

GENERAL_NAME_TYPES = {
    0: "otherName",
    1: "email",
    2: "DNS",
    3: "x400Address",
    4: "directoryName",
    5: "ediPartyName",
    6: "URI",
    7: "IP",
    8: "registeredID",
}

HASH_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.840.113549.2.5": "md5",
}


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------


@dataclass
class PublicKey:
    algorithm: str
    algorithm_oid: str
    bits: int | None = None
    curve: str | None = None
    curve_oid: str | None = None
    exponent: int | None = None
    # Raw material kept for signature verification; not serialized.
    _modulus: int | None = field(default=None, repr=False)
    _point: bytes | None = field(default=None, repr=False)
    _raw: bytes = field(default=b"", repr=False)

    def describe(self):
        if self.algorithm == "RSA" and self.bits:
            text = "RSA %d-bit" % self.bits
            if self.exponent and self.exponent != 65537:
                text += " (e=%d)" % self.exponent
            return text
        if self.algorithm == "EC":
            return "EC %s" % (self.curve or self.curve_oid or "?")
        if self.algorithm in ("Ed25519", "Ed448", "X25519", "X448"):
            return self.algorithm
        if self.bits:
            return "%s %d-bit" % (self.algorithm, self.bits)
        return self.algorithm

    def to_dict(self):
        out = {"algorithm": self.algorithm, "algorithm_oid": self.algorithm_oid}
        if self.bits:
            out["bits"] = self.bits
        if self.curve:
            out["curve"] = self.curve
        if self.curve_oid:
            out["curve_oid"] = self.curve_oid
        if self.exponent:
            out["exponent"] = self.exponent
        return out


@dataclass
class Extension:
    oid: str
    name: str
    critical: bool
    value: object = None  # parsed, JSON-friendly where we know the type


@dataclass
class Certificate:
    der: bytes
    version: int
    serial: int
    signature_algorithm: str
    signature_algorithm_oid: str
    issuer: list  # [(type, value), ...] in encoded order
    subject: list
    not_before: datetime.datetime
    not_after: datetime.datetime
    public_key: PublicKey
    extensions: list = field(default_factory=list)
    _tbs: bytes = field(default=b"", repr=False)
    _signature: bytes = field(default=b"", repr=False)
    _issuer_der: bytes = field(default=b"", repr=False)
    _subject_der: bytes = field(default=b"", repr=False)
    _sig_hash: str | None = field(default=None, repr=False)
    _sig_kind: str | None = field(default=None, repr=False)

    # -- derived views ------------------------------------------------------

    @property
    def serial_hex(self):
        text = "%X" % self.serial
        if len(text) % 2:
            text = "0" + text
        return ":".join(text[i : i + 2] for i in range(0, len(text), 2))

    @property
    def fingerprint_sha256(self):
        return _colon_hex(hashlib.sha256(self.der).hexdigest())

    @property
    def fingerprint_sha1(self):
        return _colon_hex(hashlib.sha1(self.der).hexdigest())

    @property
    def self_issued(self):
        return self._subject_der == self._issuer_der

    def _ext(self, name):
        for ext in self.extensions:
            if ext.name == name:
                return ext.value
        return None

    @property
    def sans(self):
        return self._ext("subjectAltName") or []

    @property
    def dns_names(self):
        return [v for kind, v in self.sans if kind == "DNS"]

    @property
    def ip_addresses(self):
        return [v for kind, v in self.sans if kind == "IP"]

    @property
    def key_usage(self):
        return self._ext("keyUsage") or []

    @property
    def ext_key_usage(self):
        return self._ext("extKeyUsage") or []

    @property
    def basic_constraints(self):
        return self._ext("basicConstraints") or {}

    @property
    def is_ca(self):
        return bool(self.basic_constraints.get("ca"))

    @property
    def common_name(self):
        for kind, value in self.subject:
            if kind == "CN":
                return value
        return None

    def status(self, now=None):
        now = now or datetime.datetime.now(datetime.timezone.utc)
        if now < self.not_before:
            return "not-yet-valid"
        if now > self.not_after:
            return "expired"
        return "valid"

    def days_remaining(self, now=None):
        now = now or datetime.datetime.now(datetime.timezone.utc)
        return (self.not_after - now).days

    def validity_days(self):
        return (self.not_after - self.not_before).days

    def warnings(self, now=None):
        now = now or datetime.datetime.now(datetime.timezone.utc)
        out = []
        state = self.status(now)
        if state == "expired":
            out.append("expired %d days ago" % (now - self.not_after).days)
        elif state == "not-yet-valid":
            out.append("not valid until %s" % _fmt_date(self.not_before))
        elif self.days_remaining(now) < 30:
            out.append("expires in %d days" % self.days_remaining(now))
        if self._sig_hash in ("md5", "sha1"):
            out.append(
                "weak signature hash %s — browsers reject SHA-1/MD5 certificates"
                % self._sig_hash.upper()
            )
        if self.public_key.algorithm == "RSA" and (self.public_key.bits or 0) < 2048:
            out.append("RSA key is only %d bits (< 2048)" % self.public_key.bits)
        if not self.is_ca and not self.sans and self.common_name:
            out.append(
                "no subjectAltName — modern browsers ignore the CN and will "
                "reject this for TLS"
            )
        if not self.is_ca and self.validity_days() > 825:
            out.append(
                "leaf validity is %d days (> 825, the CA/Browser Forum cap "
                "for public TLS)" % self.validity_days()
            )
        if any(name.startswith("*.") for name in self.dns_names):
            wild = [n for n in self.dns_names if n.startswith("*.")]
            out.append(
                "wildcard SAN %s covers one label only (not the bare domain, "
                "not deeper subdomains)" % ", ".join(wild)
            )
        return out

    def matches_hostname(self, hostname):
        """(matched, via) — RFC 6125 style, SAN first, CN as legacy fallback."""
        host = hostname.strip().rstrip(".").lower()
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            for candidate in self.ip_addresses:
                try:
                    if ipaddress.ip_address(candidate.split("/")[0]) == ip:
                        return True, "IP SAN"
                except ValueError:
                    continue
            return False, "no matching IP SAN"
        for pattern in self.dns_names:
            if _dns_match(pattern.lower(), host):
                return True, "DNS SAN %s" % pattern
        if not self.dns_names and self.common_name:
            if _dns_match(self.common_name.lower(), host):
                return True, "CN (legacy — no SAN present)"
        return False, "no matching DNS SAN"

    def verify_signature_from(self, issuer):
        """True/False if ``issuer``'s key signed this cert, None if unknown."""
        return _verify(
            self._sig_kind,
            self._sig_hash,
            self._tbs,
            self._signature,
            issuer.public_key,
        )

    def to_dict(self, now=None):
        now = now or datetime.datetime.now(datetime.timezone.utc)
        return {
            "subject": _name_dict(self.subject),
            "issuer": _name_dict(self.issuer),
            "serial": str(self.serial),
            "serial_hex": self.serial_hex,
            "version": self.version,
            "signature_algorithm": self.signature_algorithm,
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "status": self.status(now),
            "days_remaining": self.days_remaining(now),
            "validity_days": self.validity_days(),
            "self_issued": self.self_issued,
            "is_ca": self.is_ca,
            "public_key": self.public_key.to_dict(),
            "subject_alt_names": [
                {"type": kind, "value": value} for kind, value in self.sans
            ],
            "key_usage": self.key_usage,
            "ext_key_usage": self.ext_key_usage,
            "basic_constraints": self.basic_constraints,
            "extensions": [
                {
                    "oid": e.oid,
                    "name": e.name,
                    "critical": e.critical,
                    "value": e.value,
                }
                for e in self.extensions
            ],
            "fingerprint_sha256": self.fingerprint_sha256,
            "fingerprint_sha1": self.fingerprint_sha1,
            "warnings": self.warnings(now),
        }


@dataclass
class Csr:
    der: bytes
    subject: list
    public_key: PublicKey
    signature_algorithm: str
    signature_algorithm_oid: str
    requested_extensions: list = field(default_factory=list)
    has_challenge_password: bool = False
    _tbs: bytes = field(default=b"", repr=False)
    _signature: bytes = field(default=b"", repr=False)
    _sig_hash: str | None = field(default=None, repr=False)
    _sig_kind: str | None = field(default=None, repr=False)

    @property
    def sans(self):
        for ext in self.requested_extensions:
            if ext.name == "subjectAltName":
                return ext.value or []
        return []

    @property
    def fingerprint_sha256(self):
        return _colon_hex(hashlib.sha256(self.der).hexdigest())

    def verify_self_signature(self):
        return _verify(
            self._sig_kind, self._sig_hash, self._tbs, self._signature, self.public_key
        )

    def to_dict(self):
        return {
            "type": "csr",
            "subject": _name_dict(self.subject),
            "signature_algorithm": self.signature_algorithm,
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "public_key": self.public_key.to_dict(),
            "requested_subject_alt_names": [
                {"type": kind, "value": value} for kind, value in self.sans
            ],
            "requested_extensions": [
                {"oid": e.oid, "name": e.name, "critical": e.critical, "value": e.value}
                for e in self.requested_extensions
            ],
            "has_challenge_password": self.has_challenge_password,
            "self_signature_valid": self.verify_self_signature(),
            "fingerprint_sha256": self.fingerprint_sha256,
        }


@dataclass
class PemBlock:
    label: str
    der: bytes


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _colon_hex(text):
    text = text.upper()
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


def _fmt_date(moment):
    return moment.strftime("%Y-%m-%d")


def _name_dict(pairs):
    out = {}
    for kind, value in pairs:
        if kind in out:
            if not isinstance(out[kind], list):
                out[kind] = [out[kind]]
            out[kind].append(value)
        else:
            out[kind] = value
    return out


def format_name(pairs):
    """``CN=example.com, O=Example Inc, C=US`` in encoded order."""
    if not pairs:
        return "(empty)"
    return ", ".join("%s=%s" % (kind, value) for kind, value in pairs)


def _dns_match(pattern, host):
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        if host.endswith(suffix):
            label = host[: -len(suffix)]
            return bool(label) and "." not in label
    return False


def _verify(kind, hash_name, tbs, signature, public_key):
    if kind == "rsa":
        if public_key._modulus is None:
            return None
        return verify.verify_rsa_pkcs1(
            hash_name, tbs, signature, public_key._modulus, public_key.exponent
        )
    if kind == "ecdsa":
        if public_key._point is None or public_key.curve_oid is None:
            return None
        return verify.verify_ecdsa(
            hash_name, tbs, signature, public_key.curve_oid, public_key._point
        )
    if kind == "ed25519":
        return verify.verify_ed25519(tbs, signature, public_key._raw)
    return None


# --------------------------------------------------------------------------
# PEM / input handling
# --------------------------------------------------------------------------

_PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL
)


def parse_pem_blocks(data):
    """Extract every PEM block from bytes/str. Returns [PemBlock]."""
    if isinstance(data, bytes):
        text = data.decode("ascii", "replace")
    else:
        text = data
    blocks = []
    for match in _PEM_RE.finditer(text):
        label = match.group(1).strip()
        body = match.group(2)
        # Strip legacy PEM headers (Proc-Type: etc.) before the blank line.
        lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        b64_lines = [ln for ln in lines if ":" not in ln]
        try:
            der = base64.b64decode("".join(b64_lines), validate=False)
        except (binascii.Error, ValueError) as exc:
            raise asn1.DerError("invalid base64 in %s block: %s" % (label, exc))
        blocks.append(PemBlock(label=label, der=der))
    return blocks


def looks_like_der(data):
    return bool(data) and data[0] == 0x30


# --------------------------------------------------------------------------
# Structure parsing
# --------------------------------------------------------------------------


def _parse_name(node):
    """RDNSequence -> [(type, value), ...]."""
    pairs = []
    for rdn in node.children():
        for atv in rdn.children():
            oid_node, value_node = atv.children()
            oid = oid_node.as_oid()
            pairs.append((RDN_TYPES.get(oid, oid), value_node.as_string()))
    return pairs


def _parse_algorithm(node):
    """AlgorithmIdentifier -> (oid, params_node_or_None)."""
    children = node.children()
    oid = children[0].as_oid()
    params = children[1] if len(children) > 1 else None
    return oid, params


def _signature_info(oid, params):
    name, hash_name, kind = SIGNATURE_ALGORITHMS.get(oid, (oid, None, None))
    if kind == "rsa-pss" and params is not None:
        # RSASSA-PSS-params: [0] hashAlgorithm, [1] maskGenAlgorithm, ...
        try:
            for field_node in params.children():
                if field_node.is_context(0):
                    inner = field_node.children()[0]
                    hash_oid, _ = _parse_algorithm(inner)
                    hash_name = HASH_OIDS.get(hash_oid)
                    if hash_name:
                        name = "RSASSA-PSS (%s)" % hash_name.upper().replace(
                            "SHA", "SHA-"
                        )
        except (asn1.DerError, IndexError):
            pass
    return name, hash_name, kind


def _parse_public_key(node):
    alg_node, bit_node = node.children()
    oid, params = _parse_algorithm(alg_node)
    algorithm = PUBLIC_KEY_ALGORITHMS.get(oid, oid)
    _unused, raw = bit_node.as_bit_string()
    key = PublicKey(algorithm=algorithm, algorithm_oid=oid, _raw=raw)
    try:
        if algorithm in ("RSA", "RSA-PSS"):
            seq = asn1.parse(raw)
            modulus_node, exponent_node = seq.children()
            key._modulus = modulus_node.as_int()
            key.exponent = exponent_node.as_int()
            key.bits = key._modulus.bit_length()
        elif algorithm == "EC":
            if params is not None and params.is_universal(asn1.TAG_OID):
                key.curve_oid = params.as_oid()
                key.curve = CURVES.get(key.curve_oid)
            key._point = raw
            if raw and raw[0] == 0x04:
                key.bits = (len(raw) - 1) * 4  # two coordinates
        elif algorithm == "DSA":
            if params is not None:
                p_node = params.children()[0]
                key.bits = p_node.as_int().bit_length()
        elif algorithm in ("Ed25519", "X25519"):
            key.bits = 256
        elif algorithm in ("Ed448",):
            key.bits = 448
        elif algorithm in ("X448",):
            key.bits = 448
    except (asn1.DerError, IndexError, ValueError):
        pass  # keep algorithm name; details stay unknown rather than fatal
    return key


def _parse_general_name(node):
    kind = GENERAL_NAME_TYPES.get(node.tag, "type%d" % node.tag)
    data = node.content
    if node.tag in (1, 2, 6):  # email, DNS, URI — IA5String content
        return kind, data.decode("ascii", "replace")
    if node.tag == 7:  # IP address, optionally with netmask (name constraints)
        if len(data) in (4, 16):
            return kind, str(ipaddress.ip_address(data))
        if len(data) in (8, 32):
            half = len(data) // 2
            network = ipaddress.ip_network((data[:half], data[half:]), strict=False)
            return kind, str(network)
        return kind, data.hex()
    if node.tag == 8:  # registeredID — content is the OID value bytes
        fake = asn1.Node(0, False, asn1.TAG_OID, data, data)
        try:
            return kind, fake.as_oid()
        except asn1.DerError:
            return kind, data.hex()
    if node.tag == 4:  # directoryName — [4] wraps the Name sequence
        try:
            return kind, format_name(_parse_name(node.children()[0]))
        except (asn1.DerError, IndexError):
            return kind, "(unparseable name)"
    if node.tag == 0:  # otherName: SEQ-ish [0] { OID, [0] value }
        try:
            oid = node.children()[0].as_oid()
            return kind, oid
        except (asn1.DerError, IndexError):
            return kind, "(otherName)"
    return kind, data.hex()


def _parse_general_names(node):
    return [_parse_general_name(child) for child in node.children()]


def _parse_extension_value(name, der_bytes):
    """Best-effort decode of known extension values; None if unknown."""
    try:
        node = asn1.parse(der_bytes)
        if name in ("subjectAltName", "issuerAltName"):
            return _parse_general_names(node)
        if name == "keyUsage":
            _unused, payload = node.as_bit_string()
            bits = []
            for index, label in enumerate(KEY_USAGE_BITS):
                byte = payload[index // 8] if index // 8 < len(payload) else 0
                if byte & (0x80 >> (index % 8)):
                    bits.append(label)
            return bits
        if name == "extKeyUsage":
            return [
                EXT_KEY_USAGES.get(child.as_oid(), child.as_oid())
                for child in node.children()
            ]
        if name == "basicConstraints":
            result = {"ca": False, "path_length": None}
            for child in node.children():
                if child.is_universal(asn1.TAG_BOOLEAN):
                    result["ca"] = child.as_bool()
                elif child.is_universal(asn1.TAG_INTEGER):
                    result["path_length"] = child.as_int()
            return result
        if name == "subjectKeyIdentifier":
            return _colon_hex(node.as_octet_string().hex())
        if name == "authorityKeyIdentifier":
            result = {}
            for child in node.children():
                if child.is_context(0):
                    result["key_id"] = _colon_hex(child.content.hex())
                elif child.is_context(2):
                    result["serial"] = str(
                        int.from_bytes(child.content, "big", signed=False)
                    )
            return result
        if name == "authorityInfoAccess":
            entries = []
            for desc in node.children():
                method_node, location_node = desc.children()
                method = AIA_METHODS.get(method_node.as_oid(), method_node.as_oid())
                _kind, value = _parse_general_name(location_node)
                entries.append({"method": method, "location": value})
            return entries
        if name == "crlDistributionPoints":
            urls = []
            for point in node.children():
                for field_node in point.children():
                    if field_node.is_context(0):
                        for inner in field_node.children():
                            if inner.is_context(0):
                                for gn in inner.children():
                                    _kind, value = _parse_general_name(gn)
                                    urls.append(value)
            return urls
        if name == "certificatePolicies":
            return [child.children()[0].as_oid() for child in node.children()]
        if name == "signedCertificateTimestamps":
            # OCTET STRING wrapping a TLS-serialized SCT list.
            inner = node.as_octet_string()
            count = None
            if len(inner) >= 2:
                total = int.from_bytes(inner[:2], "big")
                offset, count = 2, 0
                while offset + 2 <= 2 + total and offset + 2 <= len(inner):
                    size = int.from_bytes(inner[offset : offset + 2], "big")
                    offset += 2 + size
                    count += 1
            return {"count": count}
    except (asn1.DerError, IndexError, ValueError):
        return None
    return None


def _parse_extensions(node):
    extensions = []
    for ext_node in node.children():
        parts = ext_node.children()
        oid = parts[0].as_oid()
        name = EXTENSIONS.get(oid, oid)
        critical = False
        value_node = parts[-1]
        if len(parts) == 3:
            critical = parts[1].as_bool()
        value = _parse_extension_value(name, value_node.as_octet_string())
        extensions.append(
            Extension(oid=oid, name=name, critical=critical, value=value)
        )
    return extensions


def parse_certificate(der):
    """Parse one DER-encoded X.509 certificate."""
    root = asn1.parse(der)
    root.expect(asn1.TAG_SEQUENCE, "Certificate")
    parts = root.children()
    if len(parts) != 3:
        raise asn1.DerError("certificate must have 3 parts, got %d" % len(parts))
    tbs_node, alg_node, sig_node = parts
    sig_oid, sig_params = _parse_algorithm(alg_node)
    sig_name, sig_hash, sig_kind = _signature_info(sig_oid, sig_params)
    _unused, signature = sig_node.as_bit_string()

    fields = tbs_node.children()
    index = 0
    version = 1
    if fields and fields[0].is_context(0):
        version = fields[0].children()[0].as_int() + 1
        index = 1
    serial = fields[index].as_int()
    # fields[index+1] is the tbs signature algorithm (same as outer).
    issuer_node = fields[index + 2]
    validity = fields[index + 3].children()
    not_before = validity[0].as_time()
    not_after = validity[1].as_time()
    subject_node = fields[index + 4]
    public_key = _parse_public_key(fields[index + 5])

    extensions = []
    for extra in fields[index + 6 :]:
        if extra.is_context(3):  # [3] EXPLICIT Extensions
            extensions = _parse_extensions(extra.children()[0])

    return Certificate(
        der=der,
        version=version,
        serial=serial,
        signature_algorithm=sig_name,
        signature_algorithm_oid=sig_oid,
        issuer=_parse_name(issuer_node),
        subject=_parse_name(subject_node),
        not_before=not_before,
        not_after=not_after,
        public_key=public_key,
        extensions=extensions,
        _tbs=tbs_node.raw,
        _signature=signature,
        _issuer_der=issuer_node.raw,
        _subject_der=subject_node.raw,
        _sig_hash=sig_hash,
        _sig_kind=sig_kind,
    )


def parse_csr(der):
    """Parse one DER-encoded PKCS#10 certification request."""
    root = asn1.parse(der)
    root.expect(asn1.TAG_SEQUENCE, "CertificationRequest")
    parts = root.children()
    if len(parts) != 3:
        raise asn1.DerError("CSR must have 3 parts, got %d" % len(parts))
    tbs_node, alg_node, sig_node = parts
    sig_oid, sig_params = _parse_algorithm(alg_node)
    sig_name, sig_hash, sig_kind = _signature_info(sig_oid, sig_params)
    _unused, signature = sig_node.as_bit_string()

    fields = tbs_node.children()
    subject_node = fields[1]
    public_key = _parse_public_key(fields[2])

    requested = []
    has_challenge = False
    if len(fields) > 3 and fields[3].is_context(0):
        for attr in fields[3].children():
            attr_parts = attr.children()
            attr_oid = attr_parts[0].as_oid()
            if attr_oid == "1.2.840.113549.1.9.7":
                has_challenge = True
            elif attr_oid == "1.2.840.113549.1.9.14":  # extensionRequest
                for value_set in attr_parts[1:]:
                    for ext_seq in value_set.children():
                        requested = _parse_extensions(ext_seq)
    return Csr(
        der=der,
        subject=_parse_name(subject_node),
        public_key=public_key,
        signature_algorithm=sig_name,
        signature_algorithm_oid=sig_oid,
        requested_extensions=requested,
        has_challenge_password=has_challenge,
        _tbs=tbs_node.raw,
        _signature=signature,
        _sig_hash=sig_hash,
        _sig_kind=sig_kind,
    )


def analyze_chain(certificates):
    """Link a bundle leaf→root and verify each signature we can.

    Returns a list of dicts: {cert, issuer_cert or None, signature_valid
    (True/False/None), notes}. Order follows the chain starting from the
    leaf (the cert that issues no other cert in the bundle); any certs
    that don't link are appended in input order.
    """
    by_subject = {}
    for cert in certificates:
        by_subject.setdefault(cert._subject_der, cert)
    issued_subjects = {c._issuer_der for c in certificates if not c.self_issued}

    def entry(cert):
        issuer = by_subject.get(cert._issuer_der)
        notes = []
        if cert.self_issued:
            valid = cert.verify_signature_from(cert)
            notes.append("self-signed (root)" if valid else "self-issued")
            if len(certificates) > 1 and valid:
                notes.append(
                    "root included in bundle — servers should not send the root"
                )
            return {"cert": cert, "issuer_cert": cert, "signature_valid": valid,
                    "notes": notes}
        if issuer is None:
            notes.append(
                "issuer not in bundle — chain is incomplete unless the "
                "client already has this issuer in its trust store"
            )
            return {"cert": cert, "issuer_cert": None, "signature_valid": None,
                    "notes": notes}
        valid = cert.verify_signature_from(issuer)
        if valid is False:
            notes.append("SIGNATURE DOES NOT VERIFY against the issuer in this bundle")
        elif valid is None:
            notes.append("signature algorithm not verifiable by x509lens")
        if not issuer.is_ca:
            notes.append("issuer is not marked CA:TRUE in basicConstraints")
        return {"cert": cert, "issuer_cert": issuer, "signature_valid": valid,
                "notes": notes}

    leaves = [c for c in certificates if c._subject_der not in issued_subjects]
    ordered, seen = [], set()
    for leaf in leaves or certificates[:1]:
        current = leaf
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            ordered.append(entry(current))
            if current.self_issued:
                break
            current = by_subject.get(current._issuer_der)
    for cert in certificates:
        if id(cert) not in seen:
            ordered.append(entry(cert))
    return ordered
