#!/usr/bin/env python3
# The unsigned probe the self-hosted realise step imports to learn whether the nix-daemon enforces require-sigs for this job.
#
# It writes one `nix-store --export` stream holding one input-addressed store path with no signature: a regular file whose
# text says what it is. A daemon that enforces signatures for an untrusted client must refuse it ("lacks a signature by a
# trusted key"). A daemon that accepts it does not enforce them, and the probe path then stays in its store until root
# deletes it, which the step reports by name.
#
# The store path's hash is derived from the NAR's sha256, never minted, so this file and the base64 in osv-scan.yml are a
# pure function of TEXT: `python3 -I tools/nix-sigprobe-export.py --base64` reproduces the workflow's OSV_SIGPROBE exactly
# (test/test_scan_posture.py checks it).
import base64
import hashlib
import struct
import sys

NAME = "osv-require-sigs-probe"
TEXT = (b"bounded-systems/ci-workflows osv-scan: an unsigned probe. If this path is in a store, that store's nix-daemon "
        b"accepted an unsigned import from an untrusted client: it does not enforce require-sigs. Root deletes it.\n")
B32 = "0123456789abcdfghijklmnpqrsvwxyz"  # nix's base32 alphabet


def u64(n):
    return struct.pack("<Q", n)


def s(b):
    return u64(len(b)) + b + b"\0" * (-len(b) % 8)


def nar(contents):
    return b"".join(s(x) for x in (b"nix-archive-1", b"(", b"type", b"regular", b"contents", contents, b")"))


def nix_b32(digest):
    # Nix's own order: 5-bit groups taken from the end of the digest.
    n = len(digest) * 8 // 5 + (1 if len(digest) * 8 % 5 else 0)
    out = []
    for i in range(n - 1, -1, -1):
        b = i * 5
        c = (digest[b // 8] >> (b % 8)) | ((digest[b // 8 + 1] << (8 - b % 8)) if b // 8 + 1 < len(digest) else 0)
        out.append(B32[c & 0x1f])
    return "".join(out)


def store_path():
    d = hashlib.sha256(nar(TEXT)).digest()
    folded = bytearray(20)
    for i, x in enumerate(d):  # nix's compressHash: fold 32 bytes onto 20 by XOR
        folded[i % 20] ^= x
    return "/nix/store/%s-%s" % (nix_b32(bytes(folded)), NAME)


def export():
    return (u64(1) + nar(TEXT) + u64(0x4558494e) + s(store_path().encode())
            + u64(0)            # references: none
            + s(b"")            # deriver: none
            + u64(0)            # no signature follows
            + u64(0))           # end of stream


if __name__ == "__main__":
    if sys.argv[1:] == ["--path"]:
        print(store_path())
    elif sys.argv[1:] == ["--base64"]:
        print(base64.b64encode(export()).decode())
    else:
        sys.stdout.buffer.write(export())
