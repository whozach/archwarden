"""Compile signature source files into the JSON database the scanner loads.

Source formats (blank lines and ``#`` comments are ignored):

* hash files:    ``<sha256 hex>  <Signature.Name>``
* pattern files: ``<Signature.Name>  <hex bytes>``

Usage::

    archwarden-sigtool build --hashes signatures/hashes.txt \
        --patterns signatures/patterns.txt -o signatures/signatures.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

FORMAT_VERSION = 1
MIN_PATTERN_LEN = 8  # bytes; keep in sync with archwarden-core
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


class SignatureSourceError(ValueError):
    """A signature source line is malformed."""


def _fields(lines: Iterable[str], source: str) -> Iterator[tuple[str, str, str]]:
    for lineno, line in enumerate(lines, start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        where = f"{source}:{lineno}"
        if len(parts) != 2:
            raise SignatureSourceError(f"{where}: expected exactly two fields")
        yield where, parts[0], parts[1]


def _check_name(name: str, where: str) -> None:
    if not _NAME_RE.fullmatch(name):
        raise SignatureSourceError(f"{where}: invalid signature name {name!r}")


def parse_hashes(lines: Iterable[str], source: str = "<hashes>") -> dict[str, str]:
    hashes: dict[str, str] = {}
    for where, digest, name in _fields(lines, source):
        digest = digest.lower()
        if not _SHA256_RE.fullmatch(digest):
            raise SignatureSourceError(f"{where}: not a SHA-256 hex digest")
        _check_name(name, where)
        if digest in hashes:
            raise SignatureSourceError(f"{where}: duplicate hash {digest}")
        hashes[digest] = name
    return hashes


def parse_patterns(lines: Iterable[str], source: str = "<patterns>") -> list[dict[str, str]]:
    patterns: list[dict[str, str]] = []
    for where, name, hex_bytes in _fields(lines, source):
        _check_name(name, where)
        try:
            data = bytes.fromhex(hex_bytes)
        except ValueError as exc:
            raise SignatureSourceError(f"{where}: pattern is not valid hex") from exc
        if len(data) < MIN_PATTERN_LEN:
            raise SignatureSourceError(
                f"{where}: pattern shorter than {MIN_PATTERN_LEN} bytes"
            )
        patterns.append({"name": name, "hex": data.hex()})
    return patterns


def build_db(hash_files: Iterable[Path], pattern_files: Iterable[Path]) -> dict:
    hashes: dict[str, str] = {}
    for path in hash_files:
        for digest, name in parse_hashes(path.read_text().splitlines(), str(path)).items():
            if digest in hashes:
                raise SignatureSourceError(f"{path}: duplicate hash {digest}")
            hashes[digest] = name
    patterns: list[dict[str, str]] = []
    for path in pattern_files:
        patterns.extend(parse_patterns(path.read_text().splitlines(), str(path)))
    return {
        "version": FORMAT_VERSION,
        "sha256": dict(sorted(hashes.items())),
        "patterns": sorted(patterns, key=lambda p: (p["name"], p["hex"])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="archwarden-sigtool", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="compile source files into a signature database")
    build.add_argument("--hashes", type=Path, action="append", default=[])
    build.add_argument("--patterns", type=Path, action="append", default=[])
    build.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        db = build_db(args.hashes, args.patterns)
    except (SignatureSourceError, OSError) as exc:
        print(f"archwarden-sigtool: {exc}", file=sys.stderr)
        return 1
    args.output.write_text(json.dumps(db, indent=2) + "\n")
    print(f"Wrote {len(db['sha256'])} hashes and {len(db['patterns'])} patterns to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
