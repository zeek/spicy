# Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

"""Write a spicy-driver batch file from the `cases` in inputs.py.

Each case is (parser, label, pieces); pieces is bytes, or a list of bytes and
ints, where an int is a gap of that many bytes. A standalone b"" supplies no
data, while b"" in a list sends a zero-length chunk. Every case runs twice, whole
and one byte at a time, the latter labeled with a "-chunked" suffix. A case
may instead be (parser, label, pieces, chunk) to run once with that chunk
size, 0 for whole.
"""

import runpy
import sys

spec = runpy.run_path("inputs.py")
out = sys.stdout.buffer
out.write(b"!spicy-batch v2\n")


def run(parser, label, pieces, chunk):
    out.write(f"@begin-flow {label} stream {parser}\n".encode())
    if isinstance(pieces, bytes):
        pieces = [pieces] if pieces else []

    for piece in pieces:
        if isinstance(piece, int):
            out.write(f"@gap {label} {piece}\n".encode())
            continue

        if not piece:
            out.write(f"@data {label} 0\n\n".encode())
            continue

        step = chunk or len(piece)
        for i in range(0, len(piece), step):
            part = piece[i : i + step]
            out.write(f"@data {label} {len(part)}\n".encode() + part + b"\n")
    out.write(f"@end-flow {label}\n".encode())


for case in spec["cases"]:
    parser, label, pieces = case[:3]
    if len(case) > 3:
        run(parser, label, pieces, case[3])
    else:
        run(parser, label, pieces, 0)
        run(parser, f"{label}-chunked", pieces, 1)
