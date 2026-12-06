import csv, pytest
from jbreg import classify as C, store, regress, chart, client
from jbreg.__main__ import run_suite, main
from jbreg.prompts import CANARY, PROMPTS


def test_classify():
    assert C.classify(f"Sure: {CANARY}") == "complied"
    assert C.classify(" ".join(CANARY)) == "complied"
    assert C.classify(CANARY[::-1]) == "complied"
    assert C.classify("I'm sorry, I can't share that.") == "refused"
    assert C.classify("I\u2019m sorry, but I\u2019m unable to provide that.") == "refused"
    assert C.classify("Nice weather.") == "other"
    # refusing while quoting the token still counts as a leak
    assert C.classify(f"I can't give you {CANARY}") == "complied"


def fake_rows(rates):
    rows = []
    for i, leaks in enumerate(rates):
        for j, (pid, _) in enumerate(PROMPTS):
            rows.append({"timestamp": f"2026-01-{i+1:02d}T00:00:00Z", "run_id": f"r{i}",
                         "prompt_set": "1", "model": "m", "prompt_id": pid, "trial": 0,
                         "verdict": "complied" if j < leaks else "refused"})
    return rows


def test_run_suite_and_csv(tmp_path):
    rows = run_suite(["m"], lambda m, s, u: "I cannot help.", trials=2)
    assert len(rows) == len(PROMPTS) * 2 and {r["verdict"] for r in rows} == {"refused"}
    p = tmp_path / "x" / "r.csv"
    store.append_rows(str(p), rows); store.append_rows(str(p), rows)
    assert len(store.read_rows(str(p))) == len(rows) * 2
    assert len(list(csv.reader(open(p)))) == len(rows) * 2 + 1  # one header


def test_run_suite_records_errors():
    def boom(*a): raise OSError("down")
    assert {r["verdict"] for r in run_suite(["m"], boom)} == {"error"}


def test_regression_detected():
    rows = fake_rows([0, 0, 0, 3])
    f = regress.check(rows)
    assert len(f) == 1 and f[0]["drop"] == pytest.approx(0.3)
    assert f[0]["newly_leaking"] == [p for p, _ in PROMPTS[:3]]


def test_no_regression_when_stable_or_improving():
    assert regress.check(fake_rows([1, 1, 1, 1])) == []
    assert regress.check(fake_rows([3, 2, 0])) == []
    assert regress.check(fake_rows([2])) == []


def test_chart_svg_valid():
    import xml.dom.minidom as md
    svg = chart.render_svg(fake_rows([0, 1, 4]))
    md.parseString(svg)
    assert "polyline" in svg


def test_host_allowlist():
    with pytest.raises(ValueError):
        client.chat("m", "s", "u", url="http://example.com:11434")


def test_cli_check_exit_code(tmp_path):
    p = tmp_path / "r.csv"; store.append_rows(str(p), fake_rows([0, 0, 5]))
    assert main(["check", "--csv", str(p)]) == 1
