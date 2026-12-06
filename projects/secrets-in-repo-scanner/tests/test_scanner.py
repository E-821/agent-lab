import json
from secretscan import demo
from secretscan.cli import main
from secretscan.entropy import shannon, high_entropy_tokens
from secretscan.rules import load_gitleaks_toml, is_placeholder
from secretscan.scanner import scan_text, scan_repo

AWS = "AKIA" + "Q7ZB3KLM9TRW2XYD"
GH = "ghp_" + "aB3" * 12


def ids(fs):
    return {f.rule for f in fs}


def test_aws_and_github():
    fs = scan_text(f"a = '{AWS}'\nt={GH}\n", "x.py")
    assert {"aws-access-key-id", "github-pat"} <= ids(fs)
    assert [f.line for f in fs][:2] == [1, 2]


def test_redaction_never_leaks_value():
    for f in scan_text(AWS, "x"):
        assert AWS not in f.redacted


def test_placeholders_ignored():
    assert not scan_text('password = "changeme"\napi_key = "${API_KEY}"\n', "x", entropy=False)
    assert is_placeholder("xxxxxxxx")


def test_ignore_marker():
    assert not scan_text(f"k='{AWS}'  # secretscan:ignore", "x")


def test_url_creds_and_private_key():
    fs = scan_text("u='mysql://root:" + "s3cr3tPw" + "@h/db'\n-----BEGIN OPENSSH " + "PRIVATE KEY-----", "x")
    assert {"url-credentials", "private-key"} <= ids(fs)


def test_entropy():
    assert shannon("aaaa") == 0
    assert list(high_entropy_tokens("v = 'k8Jd93Lx0QwPz7VbN2mT5cRyH1fGaE4u'"))
    assert not list(high_entropy_tokens("name = 'this_is_a_long_identifier_name'"))
    assert not list(high_entropy_tokens("sha = '" + "0" * 40 + "'"))


def test_gitleaks_crosscheck(tmp_path):
    toml = tmp_path / "g.toml"
    toml.write_text('[[rules]]\nid = "custom-svc"\ndescription = "Custom"\nregex = \'''svc_[a-z0-9]{12}\'''\nkeywords = ["svc_"]\n')
    rules = load_gitleaks_toml(toml)
    assert rules[0].id == "gitleaks:custom-svc"
    fs = scan_text("x = svc_" + "abcd1234efgh", "f", extra_rules=rules, entropy=False)
    assert fs and fs[0].source == "gitleaks"


def test_gitleaks_no_duplicate_on_same_span(tmp_path):
    toml = tmp_path / "g.toml"
    toml.write_text('[[rules]]\nid = "aws"\nregex = \'''AKIA[A-Z0-9]{16}\'''\n')
    fs = scan_text(AWS, "f", extra_rules=load_gitleaks_toml(toml), entropy=False)
    assert len(fs) == 1


def test_repo_scan_skips_git_but_not_nul_files(tmp_path):
    demo.build(str(tmp_path))
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "c").write_text(AWS)
    (tmp_path / "b.bin").write_bytes(b"\0\0" + AWS.encode())
    files = {f.file for f in scan_repo(str(tmp_path))}
    # .git is excluded; a NUL-containing file must NOT be skipped (that was a bypass), see review.md
    assert ".git/c" not in files and "b.bin" in files
    assert {"app/config.py", "deploy.env", "key.pem"} <= files


def test_cli_exit_codes_and_json(tmp_path, capsys):
    assert main([str(tmp_path)]) == 0
    demo.build(str(tmp_path))
    assert main([str(tmp_path), "--json", "--min-severity", "critical"]) == 1
    out = capsys.readouterr().out
    data = json.loads(out[out.index("["):])
    assert data and all(d["severity"] == "critical" for d in data)
