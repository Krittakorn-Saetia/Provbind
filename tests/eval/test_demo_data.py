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
    assert len(asked) == 4 and "page 2 of 5, scenarios" in asked[0]


def test_summary_gives_the_board_the_results_and_the_training_sets(tmp_path):
    d = dd.summary()
    assert (d["scenarios"], d["runs"], d["per_scenario"]) == (19, 95, 5)
    assert (d["attack_runs"], d["trust_runs"], d["benign_runs"], d["bad_runs"]) == (40, 25, 30, 65)
    assert (d["caught"], d["flagged"]) == (50, 0) and round(d["f1"], 2) == 0.87
    assert (d["images"], d["image_features"], d["windows"], d["window_features"]) == (22, 46, 514, 20)
    assert dd.summary(tmp_path / "none.csv", tmp_path / "none.jsonl", tmp_path / "none") == {}


def right_column(lines):
    """The text beside the scenarios, with wrapped lines read as one."""
    return " ".join(" ".join(line.split("│", 1)[1] for line in lines if "│" in line).split())


def test_the_video_page_puts_the_four_datasets_on_one_screen(tmp_path):
    run, _ = make_run(tmp_path)
    env = run / "envelopes" / f"{'61' * 32}.json"
    doc = json.loads(env.read_text())
    doc["packages"] = {"pkg:pypi/requests@2.32.3": {"depth": 1}, "pkg:pypi/requestz-helper@0.1.0": {"depth": 2}}
    env.write_text(json.dumps(doc))
    for colour in (False, True):
        out = dd.video_page(200, colour, run)
        assert len(out) <= 42 and all(dd.vlen(line) <= 200 for line in out), colour
    out = dd.video_page(200, False, run)
    first = next(line for line in out if "1  THE EVALUATION SCENARIOS" in line)
    assert "│ 2  ML-A'S CAPABILITY CORPUS (dataset D1): 22 images" in first          # side by side
    assert "5 of 5 caught" in text(out)
    beside = right_column(out)
    assert "localhost:5001/demo-app DAC_OVERRIDE ← our demo app" in beside
    assert "none (11 images): busybox:1.36, curlimages/curl:8.10.1" in beside
    assert "3 ML-B'S BENIGN WINDOWS (dataset D2): 514 windows of the demo image" in beside
    assert "261 to train · 113 to set the threshold · 140 held out" in beside
    assert "9 layers · 5,695 files · 2 packages in the SBOM · 41 programs" in beside
    assert "requestz-helper 0.1.0 (depth 2): our harmless stand-in for a compromised dependency" in beside
    narrow = dd.video_page(120, False, run)                                       # too narrow: one under the other
    assert all(len(line) <= 120 for line in narrow) and "│" not in text(narrow)
    assert text(narrow).index("1  THE EVALUATION") < text(narrow).index("2  ML-A'S")
    assert "no envelope yet: run make live-demo once first" in text(dd.video_page(200, False, tmp_path / "none"))


def test_main_video_prints_the_one_screen(tmp_path, capsys):
    assert dd.main(["--video", "--no-color", "--width", "200", "--run", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "the data we used" in out and "─" * 200 in out and "4  THE DEMO IMAGE" in out


def test_the_files_page_opens_the_dataset_folders(tmp_path):
    out = dd.files_page(200, False, tmp_path / "run-demo", root=dd.ROOT)
    page = text(out)
    assert "testbed/scenarios/" in page and "D4: the 19 scenarios, one script each" in page
    assert "attack.sh  attack2.sh  au2.sh" in page
    row = next(line for line in out if "detection_by_scenario.csv" in line and "rows" in line)
    assert "842 B" in row and "19 rows" in row and "runs flagged per scenario and system, out of 5" in row
    assert "D4: the results of its 95 runs" in page and "more: README.md, figures.json" in page
    assert any("dataset.jsonl" in line and "22 rows" in line and "46 features" in line for line in out)
    assert any("train.jsonl" in line and "261 rows" in line for line in out)
    assert any("heldout.jsonl" in line and "140 rows" in line for line in out)
    assert "ml/data/mlb/4ce219578835…/" in page and "D2: ML-B's benign windows of the demo image" in page
    assert "run-demo/" in page and "log/violations.jsonl (the hash-chained log)" in page
    assert "scenario,test_plan_id,truth,known_or_unknown,runs,PROVBIND,Falco" in page        # as stored
    assert "attack-1,R-U1,malicious,unknown,5,5" in page
    assert '{"image": "localhost:5001/demo-app", "labels": ["CAP_DAC_OVERRIDE"], "features": {' in page
    for width in (80, 120):
        assert all(len(line) <= width for line in dd.files_page(width, False, tmp_path, root=dd.ROOT)), width
    bare = text(dd.files_page(100, False, tmp_path / "run-demo", root=dd.ROOT, results=tmp_path / "none.csv",
                              corpus=tmp_path / "none.jsonl", windows=tmp_path / "none", scenarios=tmp_path / "none"))
    assert "run-demo/" in bare and "dataset.jsonl" not in bare                   # missing files: left out
