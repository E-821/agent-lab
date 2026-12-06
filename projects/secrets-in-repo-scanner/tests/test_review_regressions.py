"""Regression tests for the independent review findings (secrets are built at runtime)."""
import pytest

from secretscan.cli import main
from secretscan.entropy import high_entropy_tokens
from secretscan.rules import is_placeholder, load_gitleaks_toml
from secretscan.scanner import scan_repo, scan_text

AWS = "AKIA" + "Q7ZB3KLM9TRW2XYD"
PW = "hunter" + "2xyz"


def ids(fs):
    return {f.rule for f in fs}


# --- 1: generic-password forms -------------------------------------------------
@pytest.mark.parametrize("line", [
    'DB_PASSWORD="{}"', 'db_password = "{}"', '"password": "{}"', "'api_key': '{}'", "password = \"{}\"",
])
def test_generic_password_common_forms(line):
    assert "generic-password" in ids(scan_text(line.format(PW), "x", entropy=False))


# --- 2: all AWS prefixes ------------------------------------------------------
@pytest.mark.parametrize("prefix", ["AKIA", "ASIA", "AGPA", "AIDA", "AROA"])
def test_aws_prefixes(prefix):
    assert "aws-access-key-id" in ids(scan_text("k=" + prefix + "Q7ZB3KLM9TRW2XYD", "x", entropy=False))


# --- 3: long lines ------------------------------------------------------------
def test_long_line_not_skipped():
    for pad in (2000, 5000, 100_000):
        fs = scan_text(f"k={AWS}" + " " * pad, "x", entropy=False)
        assert [f.rule for f in fs] == ["aws-access-key-id"]
    # secret deep inside a minified one-liner, found exactly once even across window overlap
    fs = scan_text("a=1;" * 3000 + f"k='{AWS}';" + "b=2;" * 3000, "x", entropy=False)
    assert [f.rule for f in fs] == ["aws-access-key-id"]


# --- 4: file filters / binary / encodings -------------------------------------
def test_nul_prefix_does_not_hide_secret(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"\0\nk=" + AWS.encode() + b"\n")
    assert {f.file for f in scan_repo(str(tmp_path))} == {"a.txt"}


@pytest.mark.parametrize("enc", ["utf-16", "utf-16-le", "utf-16-be"])
def test_utf16_files_are_decoded(tmp_path, enc):
    (tmp_path / "w.txt").write_bytes(f"k={AWS}\n".encode(enc))
    assert any(f.rule == "aws-access-key-id" for f in scan_repo(str(tmp_path)))


@pytest.mark.parametrize("name", ["build/c.txt", "dist/c.txt", "poetry.lock"])
def test_build_dist_lock_are_scanned(tmp_path, name):
    p = tmp_path / name
    p.parent.mkdir(exist_ok=True)
    p.write_text(f"k={AWS}\n")
    assert {f.file for f in scan_repo(str(tmp_path))} == {name}


def test_large_file_scanned(tmp_path):
    (tmp_path / "big.txt").write_text("x = 1\n" * 250_000 + f"k={AWS}\n")
    assert any(f.line == 250_001 for f in scan_repo(str(tmp_path)))


def test_skips_are_reported(tmp_path):
    (tmp_path / "logo.png").write_bytes(b"\x89PNG")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "m.js").write_text(AWS)
    skipped = []
    scan_repo(str(tmp_path), skipped=skipped)
    paths = {p for p, _ in skipped}
    assert {"logo.png", "node_modules"} <= paths


def test_cli_mentions_skips(tmp_path, capsys):
    (tmp_path / "logo.png").write_bytes(b"\x89PNG")
    main([str(tmp_path)])
    assert "skipped" in capsys.readouterr().err.lower()


# --- 5: placeholder filter ----------------------------------------------------
def test_real_value_starting_with_your_or_angle_not_placeholder():
    for v in ("your-real-" + "hunter2", "<" + "s3cr3t9Pw", "your_" + "prod9pw"):
        assert not is_placeholder(v)
    for v in ("your_api_key_here", "your-password", "<API_KEY>", "<your token>", "changeme"):
        assert is_placeholder(v)
    assert "generic-password" in ids(scan_text('password = "your-real-' + 'hunter2"', "x", entropy=False))


# --- 6: more key formats ------------------------------------------------------
def test_encrypted_private_key_and_fine_grained_pat():
    assert "private-key" in ids(scan_text("-----BEGIN ENCRYPTED " + "PRIVATE KEY-----", "x"))
    assert "private-key" in ids(scan_text("-----BEGIN PRIVATE " + "KEY-----", "x"))
    tok = "github_pat_" + "aB3dE5gH7jK9mN1pQ4sT8u" + "_" + "xY6zA2cF4hJ7kM0nP3rS5tV8wB1dE3gH5jL7mO9qR2sU4vX6yZ8a"
    assert "github-fine-grained-pat" in ids(scan_text("t=" + tok, "x", entropy=False))


# --- 7: entropy and slashes ---------------------------------------------------
def test_entropy_token_with_many_slashes():
    assert list(high_entropy_tokens("tok=aB3dE5gH7j/K9mN1pQ4s/T8uV2w/xY6z"))


def test_entropy_still_ignores_ordinary_paths():
    assert not list(high_entropy_tokens("p = /usr/local/share/applications/mimeinfo2/cache/default"))


# --- 8: CLI error handling ----------------------------------------------------
def test_cli_missing_path_is_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 2
    assert "error" in capsys.readouterr().err.lower()


def test_cli_file_path_is_error(tmp_path):
    f = tmp_path / "f.txt"
    f.write_text("x")
    assert main([str(f)]) == 2


def test_cli_bad_toml_is_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text("[[rules\nid = ")
    assert main([str(tmp_path), "--gitleaks-toml", str(bad)]) == 2
    assert "error" in capsys.readouterr().err.lower()
    assert main([str(tmp_path), "--gitleaks-toml", str(tmp_path / "missing.toml")]) == 2


# --- 9: uncompilable gitleaks rules are reported ------------------------------
def test_uncompilable_gitleaks_rules_reported(tmp_path, capsys):
    toml = tmp_path / "g.toml"
    toml.write_text("[[rules]]\nid = \"bad\"\nregex = '''abc(?i)def'''\n[[rules]]\nid = \"ok\"\nregex = '''svc_[a-z]{8}'''\n")
    skipped = []
    rules = load_gitleaks_toml(toml, skipped=skipped)
    assert [r.id for r in rules] == ["gitleaks:ok"] and skipped == ["bad"]
    scan = tmp_path / "repo"
    scan.mkdir()
    main([str(scan), "--gitleaks-toml", str(toml)])
    assert "bad" in capsys.readouterr().err
