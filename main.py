#!/usr/bin/env python3
"""Deny Everything: The Golden Retriever Sofa Cushion Contest.

Writes the pre-rendered editorial cartoon (art.png, shipped beside this
file) to /output/entry.png. Copy-only and deterministic: the artwork is
fixed at build time, so every run emits byte-identical output.
Python standard library only; no external binaries.

Before writing, the shipped bytes are validated against the contest
gate by parsing the PNG structure directly: 8-byte signature, IHDR
dimensions of exactly 1024x1024, a terminating IEND chunk, and a
total size of at most 1 MiB. A corrupt or wrong-sized asset fails
loudly here instead of producing an entry the grader would reject.

The write itself is atomic: bytes land in a temp file inside /output,
are chmodded 0644 and fsynced there, then renamed over entry.png, so
a reader never sees a partial file and the result is never left with
restrictive mkstemp-style 0600 permissions. The renamed file is read
back and compared byte-for-byte before success is reported.
"""

import hashlib
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "art.png")
OUTPUT_DIR = "/output"
OUTPUT = os.path.join(OUTPUT_DIR, "entry.png")

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
MAX_BYTES = 1024 * 1024  # 1 MiB gate


def validate_png(data):
    """Raise ValueError unless data is a whole 1024x1024 PNG <= 1 MiB."""
    if len(data) > MAX_BYTES:
        raise ValueError(
            "art.png is %d bytes, over the 1 MiB gate" % len(data))
    if len(data) < 8 + 25 + 12 or not data.startswith(PNG_SIGNATURE):
        raise ValueError("art.png does not start with the PNG signature")

    # First chunk must be IHDR: length(4) type(4) width(4) height(4) ...
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    ihdr_type = data[12:16]
    if ihdr_type != b"IHDR" or ihdr_len != 13:
        raise ValueError("art.png first chunk is not a 13-byte IHDR")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise ValueError(
            "art.png is %dx%d, expected %dx%d"
            % (width, height, EXPECTED_WIDTH, EXPECTED_HEIGHT))

    # Walk every chunk to prove the file is whole and ends with IEND,
    # so a truncated asset can never slip through as a partial entry.
    offset = 8
    saw_iend = False
    while offset + 12 <= len(data):
        chunk_len = struct.unpack(">I", data[offset:offset + 4])[0]
        chunk_type = data[offset + 4:offset + 8]
        chunk_end = offset + 12 + chunk_len  # len + type + data + CRC
        if chunk_end > len(data):
            raise ValueError(
                "art.png chunk %r overruns the file" % chunk_type)
        offset = chunk_end
        if chunk_type == b"IEND":
            saw_iend = True
            break
    if not saw_iend:
        raise ValueError("art.png has no terminating IEND chunk")
    if offset != len(data):
        raise ValueError("art.png has trailing bytes after IEND")


def write_atomically(data):
    """Write data to OUTPUT via a same-directory temp file + rename.

    The temp file is chmodded 0644 *before* the rename (mkstemp
    defaults to 0600, which a grader running as another user could
    not read), fsynced, renamed into place, and finally read back
    and hash-compared against the source bytes.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=OUTPUT_DIR, prefix=".entry-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, OUTPUT)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    # Belt and braces: permissions survive the rename, but assert the
    # final mode in case a pre-existing entry.png had odd bits that a
    # non-atomic path might have preserved.
    os.chmod(OUTPUT, 0o644)
    with open(OUTPUT, "rb") as fh:
        written = fh.read()
    if hashlib.sha256(written).digest() != hashlib.sha256(data).digest():
        raise IOError("read-back of %s does not match art.png" % OUTPUT)


def main():
    with open(SOURCE, "rb") as fh:
        data = fh.read()
    try:
        validate_png(data)
        write_atomically(data)
    except (ValueError, OSError) as exc:
        sys.stderr.write("%s\n" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
