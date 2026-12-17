"""Immutable journal blocks for compact, coherent state transfer."""

import base64
import binascii
import hashlib
import hmac
import re
import zlib

import validation as check


BLOCK_BYTES = 1024 * 1024
TEXT_BYTES = 4 * BLOCK_BYTES
LEGACY_TEXT = "exposure-stage-1-journal"
LEGACY_PACKED = "exposure-stage-1-journal-zlib"
STAGE2_TEXT = "exposure-stage-2-journal"
STAGE2_PACKED = "exposure-stage-2-journal-zlib"
STAGE3_TEXT = "exposure-stage-3-journal"
STAGE3_PACKED = "exposure-stage-3-journal-zlib"
TEXT = "exposure-stage-4-journal"
PACKED = "exposure-stage-4-journal-zlib"
LEGACY = (LEGACY_TEXT, LEGACY_PACKED)
STAGE2 = (STAGE2_TEXT, STAGE2_PACKED)
STAGE3 = (STAGE3_TEXT, STAGE3_PACKED)
COMPRESSED = (PACKED, LEGACY_PACKED, STAGE2_PACKED, STAGE3_PACKED)
LEGACY_HEADER = re.compile(rb'^\{"format":"exposure-stage-1-journal","sha256":"([0-9a-f]{64})","initial":')
EVENT_BOUNDARY = re.compile(rb'\],(?=\["(?:feed|scanner|ops)",)')


class Journal:
    def __init__(self):
        self.blocks = []
        self.tail = []
        self.tail_size = 0
        self.size = 0

    def append(self, event):
        size = len(event) + 1
        if self.tail and self.tail_size + size > BLOCK_BYTES:
            self.blocks.append(pack(self.tail))
            self.tail = []
            self.tail_size = 0
        self.tail.append(event)
        self.tail_size += size
        self.size += size

    def snapshot(self):
        return self.blocks.copy(), self.tail.copy(), self.size

    def restore_blocks(self, blocks, replay):
        for block in blocks:
            events = unpack(block)
            size = sum(len(event) + 1 for event in events)
            check.require(len(events) == 1 or size <= BLOCK_BYTES, "Invalid journal block size")
            if self.tail:
                check.require(self.tail_size + len(events[0]) + 1 > BLOCK_BYTES,
                              "Invalid journal block boundary")
                self.blocks.append(previous_block)
            for event in events:
                replay(event, record=False)
            self.tail, self.tail_size = events, size
            self.size += size
            previous_block = block


def pack(events):
    return base64.b64encode(zlib.compress(b"\n".join(events), level=1))


def unpack(block):
    try:
        check.require(type(block) in (str, bytes), "Invalid journal block")
        compressed = base64.b64decode(block, validate=True)
        decoder = zlib.decompressobj()
        # Normal blocks are at most BLOCK_BYTES. Large individual valid entries
        # occupy their own block.
        data = decoder.decompress(compressed, max(BLOCK_BYTES, len(compressed) * 1032))
        check.require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                      and bool(data), "Invalid compressed journal")
        return data.split(b"\n")
    except (binascii.Error, ValueError, zlib.error):
        check.require(False, "Invalid compressed journal")


def document(initial, snapshot, migration):
    blocks, tail, size = snapshot
    if size > TEXT_BYTES:
        if tail:
            blocks.append(pack(tail))
        journal = b'["' + b'","'.join(blocks) + b'"]'
        format_name = PACKED
    else:
        events = [event for block in blocks for event in unpack(block)]
        journal = b"[" + b",".join(events + tail) + b"]"
        format_name = TEXT
    initial_bytes = check.encode(initial)
    meta = check.encode(migration)
    digest = checksum(initial_bytes, journal, meta).encode()
    return (b'{"format":"' + format_name.encode() + b'","sha256":"' + digest +
            b'","initial":' + initial_bytes + b',"migration":' + meta +
            b',"journal":' + journal + b"}")


def checksum(initial, journal, meta=None):
    digest = hashlib.sha256(initial)
    digest.update(b"\n")
    digest.update(journal)
    if meta is not None:
        digest.update(b"\n")
        digest.update(meta)
    return digest.hexdigest()


def read(payload):
    # Older versions emitted a single JSON array, sometimes hundreds of MB.
    # Validate and consume canonical exports one entry at a time.
    if len(payload) > TEXT_BYTES:
        header = LEGACY_HEADER.match(payload)
        if header is not None:
            return read_legacy(payload, header)
    document = check.decode(payload)
    check.fields(document, ("format", "sha256", "initial", "journal"), ("migration",))
    format_name, digest, initial, entries = (document[k] for k in
                                             ("format", "sha256", "initial", "journal"))
    check.require(format_name in (TEXT, PACKED, *LEGACY, *STAGE2, *STAGE3) and type(digest) is str
                  and re.fullmatch(r"[0-9a-f]{64}", digest)
                  and type(entries) is list, "Invalid export format")
    if initial is not None:
        check.reset(initial)
    migration = document.get("migration")
    if format_name in (TEXT, PACKED):
        check.fields(migration, ("as_of_floor", "known_floor", "scan_floor",
                                 "stage2_events", "stage3_events"))
        for key in ("as_of_floor", "known_floor", "scan_floor", "stage2_events", "stage3_events"):
            check.integer(migration[key], key, 0)
        check.require(migration["as_of_floor"] <= migration["known_floor"] == migration["scan_floor"]
                      and migration["stage2_events"] <= migration["stage3_events"],
                      "Invalid migration metadata")
        meta = check.encode(migration)
    elif format_name in STAGE3:
        check.fields(migration, ("floor", "events"))
        check.integer(migration["floor"], "history floor", 0)
        check.integer(migration["events"], "prior journal length", 0)
        meta = check.encode(migration)
    else:
        check.require("migration" not in document, "Unexpected migration metadata")
        meta = None
    if format_name in COMPRESSED:
        check.require(all(type(block) is str for block in entries), "Invalid journal block")
        check.require(hmac.compare_digest(digest, checksum(check.encode(initial), check.encode(entries), meta)),
                      "Invalid export checksum")
        return initial, (block.encode("ascii") for block in entries), format_name, migration
    else:
        entries = list(map(check.encode, entries))
        check.require(hmac.compare_digest(digest, checksum(check.encode(initial),
                      b"[" + b",".join(entries) + b"]", meta)), "Invalid export checksum")
        events = iter(entries)
    return initial, events, format_name, migration


def read_legacy(payload, header):
    marker = b',"journal":['
    separator = payload.find(marker, header.end())
    check.require(separator >= 0 and payload.endswith(b"]}"), "Invalid legacy export")
    initial_bytes = payload[header.end():separator]
    journal_start = separator + len(marker) - 1
    expected = checksum(initial_bytes, memoryview(payload)[journal_start:-1])
    check.require(hmac.compare_digest(expected.encode(), header[1]), "Invalid export checksum")
    initial = check.decode(initial_bytes)
    if initial is not None:
        check.reset(initial)
    check.require(check.encode(initial) == initial_bytes, "Invalid legacy export encoding")

    def events():
        start, end = journal_start + 1, len(payload) - 2
        for boundary in EVENT_BOUNDARY.finditer(payload, start, end):
            stop = boundary.start() + 1
            yield payload[start:stop]
            start = stop + 1
        if start < end:
            yield payload[start:end]

    return initial, events(), LEGACY_TEXT, None
