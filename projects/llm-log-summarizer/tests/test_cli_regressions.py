"""CLI regression tests for review findings 6-7."""
import pytest
from logsum.parser import parse_lines
from logsum.classify import classify
from logsum.__main__ import main

HDR = "Dec  5 01:00:00 web01 sshd[1]: "


def evs(*msgs):
    return list(parse_lines([HDR + m for m in msgs]))


# --- finding 6: --batch --------------------------------------------------
@pytest.mark.parametrize("n", [0, -1])
def test_bad_batch_is_rejected_cleanly(n, tmp_path, capsys):
    f = tmp_path / "l.log"; f.write_text(HDR + "x\n")
    with pytest.raises(SystemExit) as e:
        main([str(f), "--batch", str(n)])
    assert e.value.code == 2
    assert "batch" in capsys.readouterr().err.lower()


@pytest.mark.parametrize("n", [0, -1])
def test_classify_rejects_bad_batch(n):
    with pytest.raises(ValueError):
        classify(evs("x"), llm=lambda p: "{}", batch=n)


# --- finding 7: CLI I/O errors ------------------------------------------
def test_missing_input_is_clean_error(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        main([str(tmp_path / "nope.log"), "--offline"])
    assert e.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_unwritable_out_is_clean_error(tmp_path, capsys):
    f = tmp_path / "l.log"; f.write_text(HDR + "x\n")
    with pytest.raises(SystemExit) as e:
        main([str(f), "--offline", "--out", str(tmp_path / "no" / "dir" / "o.md")])
    assert e.value.code == 2
    assert "cannot write" in capsys.readouterr().err
