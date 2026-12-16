#!/usr/bin/env python3
"""Regenerate the committed seed corpora under mayhem/<target>/testsuite/.

Each seed is a well-formed MySQL server conversation (or packet) for its harness. Run from the
repo root: python3 mayhem/gen_seeds.py. Not used by build.sh; the seeds are committed."""
import os
import struct

NATIVE = b"mysql_native_password\x00"
SHA2 = b"caching_sha2_password\x00"
HANDSHAKE_HEAD = bytes([
    0x0a, 0x35, 0x2e, 0x36, 0x2e, 0x32, 0x37, 0x00, 0xae, 0x01, 0x00, 0x00, 0x36, 0x67, 0x28, 0x30, 0x57, 0x45, 0x35,
    0x79, 0x00, 0xff, 0xf7, 0x21, 0x02, 0x00, 0x7f, 0x80, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x23, 0x40, 0x57, 0x76, 0x6a, 0x32, 0x59, 0x48, 0x3f, 0x43, 0x71, 0x2f, 0x00])
HANDSHAKE_NATIVE = HANDSHAKE_HEAD + NATIVE
HANDSHAKE_SHA2 = HANDSHAKE_HEAD + SHA2
COLUMN = bytes([0x03, 0x64, 0x65, 0x66, 0x00, 0x00, 0x00, 0x11, 0x40, 0x40, 0x76, 0x65, 0x72,
                0x73, 0x69, 0x6f, 0x6e, 0x5f, 0x63, 0x6f, 0x6d, 0x6d, 0x65, 0x6e, 0x74, 0x00,
                0x0c, 0x21, 0x00, 0x18, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x1f, 0x00, 0x00])
OK = bytes([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
EOF_PKT = bytes([0xfe, 0x00, 0x00, 0x02, 0x00])
ERR = bytes([0xff, 0x15, 0x04, 0x23]) + b"28000" + b"Access denied"


def pkt(seq, payload):
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xff]) + payload


def lenenc_str(b):
    return bytes([len(b)]) + b


def write(target, name, data):
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), target, "testsuite")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


def connect(handshake=HANDSHAKE_NATIVE, sha2=False):
    s = pkt(0, handshake)
    if sha2:
        s += pkt(2, b"\x01\x03")  # caching_sha2 fast-auth success
        s += pkt(3, OK)
    else:
        s += pkt(2, OK)
    return s


def main():
    # fuzz_client: connect, ping, change_db, query (1 column, 2 rows), close.
    query = pkt(1, b"\x01") + pkt(2, COLUMN) + pkt(3, EOF_PKT) + pkt(4, lenenc_str(b"8.0.33")) + \
        pkt(5, b"\xfb") + pkt(6, EOF_PKT)
    full = pkt(1, OK) + pkt(1, OK) + query
    write("fuzz_client", "native_full", connect() + full)
    write("fuzz_client", "sha2_full", connect(HANDSHAKE_SHA2, sha2=True) + full)
    write("fuzz_client", "sha2_full_auth", pkt(0, HANDSHAKE_SHA2) + pkt(2, b"\x01\x04"))
    write("fuzz_client", "auth_switch",
          pkt(0, HANDSHAKE_NATIVE) + pkt(2, b"\xfe" + NATIVE + b"A" * 20 + b"\x00") + pkt(4, OK) + full)
    write("fuzz_client", "auth_err", pkt(0, HANDSHAKE_NATIVE) + pkt(2, ERR))

    # fuzz_stmt: connect, prepare (1 param, 1 column), execute (1 column, 1 binary row), reset.
    stmt_ok = b"\x00" + struct.pack("<IHHBH", 1, 1, 1, 0, 0)
    prepare = pkt(1, stmt_ok) + pkt(2, COLUMN) + pkt(3, EOF_PKT) + pkt(4, COLUMN) + pkt(5, EOF_PKT)
    execute = pkt(1, b"\x01") + pkt(2, COLUMN) + pkt(3, EOF_PKT) + \
        pkt(4, b"\x00\x00" + lenenc_str(b"hello")) + pkt(5, b"\x00\x04") + pkt(6, EOF_PKT)
    write("fuzz_stmt", "prepare_execute", connect() + prepare + execute + pkt(1, OK))

    # fuzz_parse: selector, 4-byte capabilities (PROTOCOL_41 | TRANSACTIONS | SESSION_TRACK), payload.
    caps = struct.pack("<I", 0x00000200 | 0x00002000 | 0x00800000)
    write("fuzz_parse", "handshake", b"\x00" + caps + HANDSHAKE_NATIVE)
    write("fuzz_parse", "auth_switch", b"\x01" + caps + b"\xfe" + NATIVE + b"A" * 20 + b"\x00")
    write("fuzz_parse", "ok", b"\x02" + caps + OK)
    write("fuzz_parse", "eof", b"\x03" + caps + EOF_PKT)
    write("fuzz_parse", "err", b"\x04" + caps + ERR)
    write("fuzz_parse", "result", b"\x05" + caps + b"\x03")
    write("fuzz_parse", "stmt_ok", b"\x06" + caps + stmt_ok)

    # fuzz_column_row: (N-1) | field_list flag, then (len16, column packet)*, then the row.
    col = struct.pack("<H", len(COLUMN)) + COLUMN
    write("fuzz_column_row", "one_text", b"\x00" + col + lenenc_str(b"Homebrew"))
    write("fuzz_column_row", "two_null", b"\x01" + col + col + b"\xfb\xfb")
    write("fuzz_column_row", "binary", b"\x00" + col + b"\x00\x00" + lenenc_str(b"hello"))

    # fuzz_packet_parser: chunk-size seed, then a framed server stream.
    write("fuzz_packet_parser", "stream", b"\x5a" + connect() + query)


if __name__ == "__main__":
    main()
