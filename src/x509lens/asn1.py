"""A minimal ASN.1 DER reader — just enough for X.509, no dependencies.

DER is the binary encoding inside every PEM block. Each value is a TLV:
tag byte(s), length byte(s), then the content. This module parses that
into a tree of :class:`Node` objects and knows how to read the primitive
types X.509 actually uses (INTEGER, OID, BIT STRING, the string types,
UTCTime / GeneralizedTime).
"""

from __future__ import annotations

import datetime

# Universal tag numbers we care about.
TAG_BOOLEAN = 1
TAG_INTEGER = 2
TAG_BIT_STRING = 3
TAG_OCTET_STRING = 4
TAG_NULL = 5
TAG_OID = 6
TAG_UTF8 = 12
TAG_SEQUENCE = 16
TAG_SET = 17
TAG_PRINTABLE = 19
TAG_TELETEX = 20
TAG_IA5 = 22
TAG_UTC_TIME = 23
TAG_GENERALIZED_TIME = 24
TAG_VISIBLE = 26
TAG_UNIVERSAL = 28
TAG_BMP = 30

CLASS_UNIVERSAL = 0
CLASS_APPLICATION = 1
CLASS_CONTEXT = 2
CLASS_PRIVATE = 3


class DerError(ValueError):
    """Raised when bytes are not well-formed DER."""


class Node:
    """One parsed DER value.

    ``raw`` is the full TLV encoding (needed verbatim for signature
    verification and fingerprints), ``content`` is just the value bytes.
    Children are parsed lazily via :meth:`children`.
    """

    __slots__ = ("cls", "constructed", "tag", "content", "raw", "_children")

    def __init__(self, cls, constructed, tag, content, raw):
        self.cls = cls
        self.constructed = constructed
        self.tag = tag
        self.content = content
        self.raw = raw
        self._children = None

    def is_universal(self, tag):
        return self.cls == CLASS_UNIVERSAL and self.tag == tag

    def is_context(self, tag):
        return self.cls == CLASS_CONTEXT and self.tag == tag

    def children(self):
        """Parse the content as a sequence of child TLVs."""
        if self._children is None:
            self._children = parse_all(self.content)
        return self._children

    def expect(self, tag, what="value"):
        if not self.is_universal(tag):
            raise DerError(
                "expected %s (universal tag %d), got class %d tag %d"
                % (what, tag, self.cls, self.tag)
            )
        return self

    # -- primitive readers -------------------------------------------------

    def as_int(self):
        self.expect(TAG_INTEGER, "INTEGER")
        if not self.content:
            raise DerError("empty INTEGER")
        return int.from_bytes(self.content, "big", signed=True)

    def as_bool(self):
        self.expect(TAG_BOOLEAN, "BOOLEAN")
        return any(self.content)

    def as_oid(self):
        self.expect(TAG_OID, "OBJECT IDENTIFIER")
        data = self.content
        if not data:
            raise DerError("empty OID")
        first = data[0]
        arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
        value = 0
        pending = False
        for byte in data[1:]:
            value = (value << 7) | (byte & 0x7F)
            pending = True
            if not byte & 0x80:
                arcs.append(value)
                value = 0
                pending = False
        if pending:
            raise DerError("truncated OID arc")
        return ".".join(str(a) for a in arcs)

    def as_bit_string(self):
        """Return (unused_bits, payload_bytes)."""
        self.expect(TAG_BIT_STRING, "BIT STRING")
        if not self.content:
            raise DerError("empty BIT STRING")
        unused = self.content[0]
        if unused > 7:
            raise DerError("BIT STRING unused-bits count %d > 7" % unused)
        return unused, self.content[1:]

    def as_octet_string(self):
        self.expect(TAG_OCTET_STRING, "OCTET STRING")
        return self.content

    def as_string(self):
        """Decode any of the ASN.1 string types X.509 names use."""
        data = self.content
        if self.tag == TAG_UTF8:
            return data.decode("utf-8", "replace")
        if self.tag == TAG_BMP:
            return data.decode("utf-16-be", "replace")
        if self.tag == TAG_UNIVERSAL:
            return data.decode("utf-32-be", "replace")
        if self.tag == TAG_TELETEX:
            # T.61 is close enough to latin-1 for display purposes.
            return data.decode("latin-1", "replace")
        # PrintableString, IA5String, VisibleString, and anything else.
        return data.decode("ascii", "replace")

    def as_time(self):
        """Parse UTCTime / GeneralizedTime into an aware UTC datetime."""
        text = self.content.decode("ascii", "replace").strip()
        if self.is_universal(TAG_UTC_TIME):
            return _parse_utc_time(text)
        if self.is_universal(TAG_GENERALIZED_TIME):
            return _parse_generalized_time(text)
        raise DerError("not a time value (tag %d)" % self.tag)

    def __repr__(self):
        return "<Node cls=%d tag=%d len=%d>" % (self.cls, self.tag, len(self.content))


def _tz_offset(text):
    """Split a trailing Z / +hhmm / -hhmm off an ASN.1 time string."""
    if text.endswith(("Z", "z")):
        return text[:-1], datetime.timezone.utc
    for i in range(len(text) - 1, 0, -1):
        if text[i] in "+-":
            sign = 1 if text[i] == "+" else -1
            digits = text[i + 1 :].replace(":", "")
            if len(digits) == 4 and digits.isdigit():
                delta = datetime.timedelta(
                    hours=int(digits[:2]), minutes=int(digits[2:])
                )
                return text[:i], datetime.timezone(sign * delta)
            break
    # DER requires an explicit zone; assume UTC rather than failing.
    return text, datetime.timezone.utc


def _parse_utc_time(text):
    # YYMMDDHHMM[SS](Z|+hhmm|-hhmm). RFC 5280: YY < 50 is 20YY, else 19YY.
    body, tz = _tz_offset(text)
    body = body.split(".")[0].split(",")[0]
    if len(body) not in (10, 12) or not body.isdigit():
        raise DerError("malformed UTCTime %r" % text)
    yy = int(body[0:2])
    year = 2000 + yy if yy < 50 else 1900 + yy
    second = int(body[10:12]) if len(body) == 12 else 0
    return datetime.datetime(
        year,
        int(body[2:4]),
        int(body[4:6]),
        int(body[6:8]),
        int(body[8:10]),
        second,
        tzinfo=tz,
    ).astimezone(datetime.timezone.utc)


def _parse_generalized_time(text):
    # YYYYMMDDHH[MM[SS[.fff]]](Z|+hhmm|-hhmm)
    body, tz = _tz_offset(text)
    frac = 0
    for sep in (".", ","):
        if sep in body:
            body, _, tail = body.partition(sep)
            digits = "".join(c for c in tail if c.isdigit())
            if digits:
                frac = int((digits + "000000")[:6])
            break
    if len(body) not in (10, 12, 14) or not body.isdigit():
        raise DerError("malformed GeneralizedTime %r" % text)
    minute = int(body[10:12]) if len(body) >= 12 else 0
    second = int(body[12:14]) if len(body) == 14 else 0
    return datetime.datetime(
        int(body[0:4]),
        int(body[4:6]),
        int(body[6:8]),
        int(body[8:10]),
        minute,
        second,
        frac,
        tzinfo=tz,
    ).astimezone(datetime.timezone.utc)


def parse_one(data, offset=0):
    """Parse one TLV starting at ``offset``; return (Node, next_offset)."""
    start = offset
    if offset >= len(data):
        raise DerError("unexpected end of data")
    first = data[offset]
    offset += 1
    cls = first >> 6
    constructed = bool(first & 0x20)
    tag = first & 0x1F
    if tag == 0x1F:  # multi-byte tag number
        tag = 0
        while True:
            if offset >= len(data):
                raise DerError("truncated tag")
            byte = data[offset]
            offset += 1
            tag = (tag << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break

    if offset >= len(data):
        raise DerError("truncated length")
    length_byte = data[offset]
    offset += 1
    if length_byte == 0x80:
        raise DerError("indefinite length is not valid DER")
    if length_byte & 0x80:
        count = length_byte & 0x7F
        if count == 0 or count > 4:
            raise DerError("unsupported length-of-length %d" % count)
        if offset + count > len(data):
            raise DerError("truncated length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = length_byte

    end = offset + length
    if end > len(data):
        raise DerError(
            "value of %d bytes overruns input (%d left)" % (length, len(data) - offset)
        )
    node = Node(cls, constructed, tag, data[offset:end], data[start:end])
    return node, end


def parse_all(data):
    """Parse ``data`` as a concatenation of TLVs (must consume it all)."""
    nodes = []
    offset = 0
    while offset < len(data):
        node, offset = parse_one(data, offset)
        nodes.append(node)
    return nodes


def parse(data):
    """Parse exactly one top-level DER value."""
    node, end = parse_one(data, 0)
    if end != len(data):
        raise DerError("%d trailing bytes after top-level value" % (len(data) - end))
    return node
