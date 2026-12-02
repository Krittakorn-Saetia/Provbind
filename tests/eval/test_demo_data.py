"""eval/demo_data.py: the data we used, for the audience of the live demo."""
import csv
import json

from eval import demo_data as dd
from tests.eval.test_demo_board import make_run


def text(lines):
    return "\n".join(lines)


def test_every_scenario_in_the_results_has_a_description_and_a_kind():
    rows = dd.read_csv(dd.RESULTS)
    assert len(rows) == 19
    assert {r["scenario"] for r in rows} == set(dd.SCENARIOS)
    for r in rows:
        kind = dd.SCENARIOS[r["scenario"]][0]
        assert (kind == "benign") == (r["truth"] == "benign"), r["scenario"]


def test_the_scenarios_page_gives_the_runs_and_what_provbind_did():
    out = text(dd.scenarios_page(110, False))
    assert "19 scenarios × 5 runs = 95 runs" in out
    assert "40 runtime-attack runs · 25 trust-problem runs · 30 benign runs" in out
    assert "RUNTIME ATTACKS (8 scenarios, 40 runs)" in out and "TRUST PROBLEMS (5 scenarios, 25 runs)" in out
    assert "BENIGN RUNS (6 scenarios, 30 runs)" in out
    assert "attack-1       drops a program in /tmp, runs it, edits /etc/passwd" in out
    assert "5 of 5 caught" in out and "0 of 5 flagged" in out
    assert ("PROVBIND caught 25 of 40 runtime attacks and 25 of 25 trust problems, and flagged 0 of 30 benign "
            "runs.") in out
    assert "Missed by design or by its signals: rk-2, ru-5, au-2" in out


def test_the_scenarios_page_reads_whatever_the_results_file_says(tmp_path):
    path = tmp_path / "results.csv"
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "test_plan_id", "truth", "known_or_unknown", "runs", "PROVBIND"])
        w.writerow(["attack-1", "R-U1", "malicious", "unknown", "5", "3"])
        w.writerow(["new-one", "X-1", "malicious", "unknown", "5", "0"])
    out = text(dd.scenarios_page(100, False, path))
    assert "3 of 5 caught" in out and "new-one" in out and "(X-1)" in out
    assert "PROVBIND caught 3 of 10 runtime attacks" in out
    assert "no results file" in text(dd.scenarios_page(100, False, tmp_path / "missing.csv"))


def test_the_images_page_lists_the_corpus_and_a_sample_row():
    out = text(dd.images_page(120, False))
    prose = " ".join(out.split())                                       # wrapped lines read as one
    assert "22 images, each run twice for 120 s under Tetragon" in prose
    assert "7 distinct capabilities, 1.36 per image" in prose
    assert "learned: the 4 used by 3 or more images (CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_SETGID, CAP_SETUID)" in prose
    assert "nginx:1.27" in out and "CHOWN, DAC_OVERRIDE, SETGID, SETUID" in out
    assert "← our demo app" in out
    assert "one sample row (localhost:5001/demo-app)" in out and "46 in" in out


def test_the_windows_page_counts_the_windows_and_shows_one():
    out = text(dd.windows_page(120, False))
    assert "261 windows to train, 113 to set the threshold, 140 held out" in out
    assert "one sample window (/usr/local/bin/python, 4 events" in out and "write=2" in out


def test_the_demo_page_lists_the_sbom_packages_and_marks_the_stand_in(tmp_path):
    run, _ = make_run(tmp_path)
    env = run / "envelopes" / f"{'61' * 32}.json"
    doc = json.loads(env.read_text())
    doc["packages"] = {"pkg:pypi/requests@2.32.3": {"depth": 1}, "pkg:pypi/requestz-helper@0.1.0": {"depth": 2},
                       "pkg:deb/debian/libc6@2.36-9?arch=amd64": {"depth": 3}}
    env.write_text(json.dumps(doc))
    out = text(dd.demo_page(120, False, run))
    assert "9 layers · 5,695 files · 3 packages in the SBOM · 41 programs" in out
    assert "requests 2.32.3" in out and "libc6 2.36-9" in out
    line = next(l for l in out.splitlines() if "requestz-helper" in l)
    assert "depth 2" in line and "stand-in for a compromised dependency" in line
    assert out.index("requests 2.32.3") < out.index("libc6 2.36-9")              # the app's packages first
    assert "run make live-demo first" in text(dd.demo_page(100, False, tmp_path / "none"))


def test_no_line_is_wider_than_the_terminal(tmp_path):
    run, _ = make_run(tmp_path)
    for width in (80, 100, 140):
        for page in dd.pages(width, False, run).values():
            assert all(len(line) <= width for line in page), width


def test_main_prints_the_pages_asked_for(tmp_path, capsys):
    assert dd.main(["--page", "scenarios", "--no-color", "--width", "100", "--run", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "the data we used" in out and "THE EVALUATION SCENARIOS" in out and "CAPABILITY CORPUS" not in out


def test_step_mode_waits_for_enter_between_pages(tmp_path, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "")
    assert dd.main(["--step", "--no-color", "--width", "100", "--run", str(tmp_path)]) == 0
    assert len(asked) == 3 and "page 2 of 4, images" in asked[0]
