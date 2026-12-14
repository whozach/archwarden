import json

import pytest

from archwarden_tools.sigtool import (
    SignatureSourceError,
    build_db,
    main,
    parse_hashes,
    parse_patterns,
)

DIGEST = "ab" * 32


def test_parse_hashes_normalizes_and_skips_comments():
    lines = ["# comment", "", f"{DIGEST.upper()}  Test.Sig  # trailing"]
    assert parse_hashes(lines) == {DIGEST: "Test.Sig"}


@pytest.mark.parametrize(
    "line",
    ["abcd Test.Sig", f"{DIGEST}", f"{DIGEST} bad/name", f"{DIGEST} A B"],
)
def test_parse_hashes_rejects_malformed_lines(line):
    with pytest.raises(SignatureSourceError):
        parse_hashes([line])


def test_parse_hashes_rejects_duplicates():
    with pytest.raises(SignatureSourceError, match="duplicate"):
        parse_hashes([f"{DIGEST} A", f"{DIGEST} B"])


def test_parse_patterns():
    assert parse_patterns(["Test.Pat 6D616C6963696F7573"]) == [
        {"name": "Test.Pat", "hex": "6d616c6963696f7573"}
    ]
    with pytest.raises(SignatureSourceError, match="shorter"):
        parse_patterns(["Test.Pat 00ff"])
    with pytest.raises(SignatureSourceError, match="hex"):
        parse_patterns(["Test.Pat zzzzzzzzzzzzzzzz"])


def test_build_and_cli_round_trip(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text(f"{DIGEST}  Test.Sig\n")
    patterns = tmp_path / "patterns.txt"
    patterns.write_text("Test.Pat 6d616c6963696f7573\n")
    out = tmp_path / "db.json"

    assert main(["build", "--hashes", str(hashes), "--patterns", str(patterns), "-o", str(out)]) == 0
    assert json.loads(out.read_text()) == build_db([hashes], [patterns])
    assert json.loads(out.read_text())["version"] == 1


def test_cli_reports_errors(tmp_path, capsys):
    bad = tmp_path / "hashes.txt"
    bad.write_text("nope Test.Sig\n")
    assert main(["build", "--hashes", str(bad), "-o", str(tmp_path / "db.json")]) == 1
    assert "hashes.txt:1" in capsys.readouterr().err
