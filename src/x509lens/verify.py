"""Pure-Python signature verification for certificate chains and CSRs.

Only verification (never signing), and only the algorithms that cover
essentially every real-world certificate: RSA PKCS#1 v1.5, ECDSA over
the NIST curves + secp256k1, and Ed25519. Anything else (RSASSA-PSS,
Ed448, DSA) reports ``None`` — "cannot check" — rather than guessing.
"""

from __future__ import annotations

import hashlib

from . import asn1

# DigestInfo prefixes for RSA PKCS#1 v1.5 (RFC 8017 §9.2 notes).
_DIGEST_INFO_PREFIX = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

# (p, a, b, gx, gy, n) for the curves we can verify ECDSA on.
_CURVES = {
    "1.2.840.10045.3.1.1": (  # secp192r1 / P-192
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC,
        0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1,
        0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012,
        0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811,
        0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
    ),
    "1.3.132.0.33": (  # secp224r1 / P-224
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
        0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
        0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
        0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
    ),
    "1.2.840.10045.3.1.7": (  # secp256r1 / P-256
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    "1.3.132.0.34": (  # secp384r1 / P-384
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    ),
    "1.3.132.0.35": (  # secp521r1 / P-521
        (1 << 521) - 1,
        (1 << 521) - 4,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    ),
    "1.3.132.0.10": (  # secp256k1
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        0,
        7,
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
}


def verify_rsa_pkcs1(hash_name, message, signature, modulus, exponent):
    """True/False for an RSA PKCS#1 v1.5 signature."""
    prefix = _DIGEST_INFO_PREFIX.get(hash_name)
    if prefix is None or modulus <= 0 or exponent <= 0:
        return None
    k = (modulus.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(k, "big")
    digest = hashlib.new(hash_name, message).digest()
    expected_tail = prefix + digest
    if k < len(expected_tail) + 11:
        return False
    expected = (
        b"\x00\x01"
        + b"\xff" * (k - len(expected_tail) - 3)
        + b"\x00"
        + expected_tail
    )
    return em == expected


def _ec_add(p, a, point1, point2):
    if point1 is None:
        return point2
    if point2 is None:
        return point1
    x1, y1 = point1
    x2, y2 = point2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if point1 == point2:
        slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return x3, y3


def _ec_mul(p, a, scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _ec_add(p, a, result, addend)
        addend = _ec_add(p, a, addend, addend)
        scalar >>= 1
    return result


def verify_ecdsa(hash_name, message, signature_der, curve_oid, public_point):
    """True/False for ECDSA, or None for a curve we don't know."""
    params = _CURVES.get(curve_oid)
    if params is None:
        return None
    p, a, _b, gx, gy, n = params
    size = (p.bit_length() + 7) // 8
    if len(public_point) != 1 + 2 * size or public_point[0] != 0x04:
        return None  # compressed points: real CAs don't issue these
    qx = int.from_bytes(public_point[1 : 1 + size], "big")
    qy = int.from_bytes(public_point[1 + size :], "big")
    try:
        seq = asn1.parse(signature_der)
        r_node, s_node = seq.children()
        r, s = r_node.as_int(), s_node.as_int()
    except (asn1.DerError, ValueError):
        return False
    if not (1 <= r < n and 1 <= s < n):
        return False
    digest = hashlib.new(hash_name, message).digest()
    z = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - n.bit_length()
    if excess > 0:
        z >>= excess
    w = pow(s, -1, n)
    point = _ec_add(
        p, a, _ec_mul(p, a, z * w % n, (gx, gy)), _ec_mul(p, a, r * w % n, (qx, qy))
    )
    return point is not None and point[0] % n == r


# -- Ed25519 (RFC 8032), verification only --------------------------------

_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_decode_point(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _ED_P:
        return None
    # x^2 = (y^2 - 1) / (d*y^2 + 1)
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    x = pow(u * pow(v, -1, _ED_P) % _ED_P, (_ED_P + 3) // 8, _ED_P)
    if (v * x * x - u) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    if (v * x * x - u) % _ED_P != 0:
        return None
    if x & 1 != sign:
        x = _ED_P - x
    return x, y


def _ed_add(point1, point2):
    x1, y1 = point1
    x2, y2 = point2
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, -1, _ED_P) % _ED_P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, -1, _ED_P) % _ED_P
    return x3, y3


def _ed_mul(scalar, point):
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result


_ED_BASE = _ed_decode_point(
    bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
)


def verify_ed25519(message, signature, public_key):
    """True/False for an Ed25519 signature (cofactorless equation)."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    r_point = _ed_decode_point(signature[:32])
    a_point = _ed_decode_point(public_key)
    s = int.from_bytes(signature[32:], "little")
    if r_point is None or a_point is None or s >= _ED_L:
        return False
    h = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    )
    return _ed_mul(s, _ED_BASE) == _ed_add(r_point, _ed_mul(h, a_point))
