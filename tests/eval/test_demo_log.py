"""eval/demo_log.py: the live log for the audience of the live demo."""
import io
import json

from eval import demo_log as dl
from tests.eval.test_demo_board import make_run


def write_service_logs(run):
    (run / "logs" / "controller.log").write_text(
        "[controller] INFO watching pods in namespace demo\n"
        "[controller] INFO 616161616161 verified: signature and both attestations verified\n"
        "[controller] ERROR compiler exit 1: boom\n")
    (run / "logs" / "node.log").write_text(
        "2026-12-02 08:00:03,512 INFO provbind.node: monitoring demo; run folder run-demo; 1 bindings\n"
        "2026-12-02 08:00:03,600 DEBUG provbind.node.store: not for the audience\n")
    (run / "logs" / "alerts.log").write_text(
        "[alerts] INFO alr-1 det-1 D_exec/outside_closure 30 low demo-app /usr/bin/ls\n"
        "[attribute] INFO the neo4j package is not installed; layer paths come from the envelope\n")
    (run / "logs" / "trust.log").write_text("[trust] WARNING alr-3 trust withdrawn for 616161616161: comp: MAL\n")
    (run / "falco.jsonl").write_text("".join(json.dumps(e) + "\n" for e in [
        {"time": "2026-12-02T08:00:15Z", "rule": "Terminal shell in container", "priority": "Notice",
         "output_fields": {"k8s.ns.name": "demo", "k8s.pod.name": "demo-app-7d9f8c6b5-x2k4q"}},
        {"time": "2026-12-02T08:00:16Z", "rule": "Read sensitive file untrusted", "priority": "Warning",
         "output_fields": {"k8s.ns.name": "", "k8s.pod.name": ""}}]))      # the VM's own programs


def lines(entries):
    return [f"{source} {text}" for _, source, _, text in entries]


def test_the_log_shows_steps_services_records_and_falco_for_the_app(tmp_path):
    run, _ = make_run(tmp_path)
    write_service_logs(run)
    out = "\n".join(lines(dl.Log(run).poll()))
    assert "STEP the demo will run 5 steps: envelope, shell, trust, attack, log" in out
    assert "STEP ▶ step 3 trust: advisory MAL-2026-9001 names requestz-helper 0.1.0, while the app runs" in out
    assert "STEP ✓ step 5 log done: one character changed in record k=4" in out
    assert "control watching pods in namespace demo" in out
    assert "control ERROR: compiler exit 1: boom" in out
    assert "verify monitoring demo; run folder run-demo; 1 bindings" in out and "not for the audience" not in out
    assert "alerts the neo4j package is not installed" in out
    assert "alr-1 det-1" not in out                                     # the LOG line shows that alert
    assert "trust WARNING: alr-3 trust withdrawn for 616161616161" in out
    assert "LOG k=1 #" in out and "LOW 30  logged, not an alert: /usr/bin/ls · layer 1 of 9 · package coreutils 9.1-1" in out
    assert "TRUST  trust withdrawn: component advisory · layer 6 of 9 · package requestz-helper 0.1.0" in out
    assert "CRITICAL 90  Undeclared program executed: /tmp/.x9" in out
    assert "falco Terminal shell in container (Notice) · pod demo-app-7d9f8c6b5-x2k4q" in out
    assert "Read sensitive file" not in out
    assert "CHECK" not in out                                           # a chain that verifies says nothing


def test_each_record_shows_its_hash_next_to_the_one_before(tmp_path):
    run, _ = make_run(tmp_path)
    entries = [json.loads(l) for l in (run / "log" / "violations.jsonl").read_text().splitlines()]
    out = lines(dl.Log(run).poll())
    for e in entries:
        assert any(f"LOG k={e['k']} #{e['hash'][:8]} ← #{e['prev'][:8]}" in line for line in out)


def test_only_new_lines_come_on_the_next_poll(tmp_path):
    run, _ = make_run(tmp_path)
    write_service_logs(run)
    log = dl.Log(run, stamp=lambda: "12:00:00")
    first = log.poll()
    assert all(when == " " * 8 for when, source, _, _ in first if source in ("control", "verify", "trust"))
    assert log.poll() == []
    with open(run / "logs" / "controller.log", "a") as f:
        f.write("[controller] INFO bound 3f2a1b9c8d7e -> 616161616161 (verified True, envelope_ready True)\n")
        f.write("[controller] INFO half a line")                           # not complete yet
    assert lines(log.poll()) == ["control bound 3f2a1b9c8d7e -> 616161616161 (verified True, envelope_ready True)"]
    assert dl.Log(run).poll()[0][0] != "12:00:00"


def test_a_changed_record_gives_a_broken_check_and_the_restore_a_good_one(tmp_path):
    run, _ = make_run(tmp_path)
    log = dl.Log(run, stamp=lambda: "12:00:00")
    log.poll()
    path = run / "log" / "violations.jsonl"
    original = path.read_text()
    changed = original.splitlines()
    changed[3] = changed[3].replace("no layer of the attested", "no layer of the attestad")
    path.write_text("\n".join(changed) + "\n")
    out = log.poll()
    assert lines(out) == ["CHECK ✗ BROKEN at record k=4: record 4: hash does not match its record"]
    assert out[0][2] == "bad"
    path.write_text(original)
    assert lines(log.poll()) == ["CHECK ✓ the log verifies again: 6 records, each hash matches its record"]
    assert log.poll() == []                                             # each record is shown once


def test_a_log_that_is_broken_from_the_start_says_so_at_once(tmp_path):
    run, _ = make_run(tmp_path)
    path = run / "log" / "violations.jsonl"
    changed = path.read_text().splitlines()
    changed[1] = changed[1].replace("not reachable", "not reachablf")
    path.write_text("\n".join(changed) + "\n")
    assert "CHECK ✗ BROKEN at record k=2" in "\n".join(lines(dl.Log(run).poll()))


def test_long_lines_wrap_once_under_their_text():
    line = dl.format_line("08:00:44", "LOG", "critical", "word " * 60, 60, False)
    rows = line.split("\n")
    assert len(rows) == 2 and all(len(r) <= 60 for r in rows)
    assert rows[1].startswith(" " * len("08:00:44  LOG     ")) and rows[1].endswith("…")


def test_follow_once_prints_the_banner_and_the_log(tmp_path):
    run, _ = make_run(tmp_path)
    out = io.StringIO()
    dl.follow(run, False, keep_going=False, out=out)
    text = out.getvalue()
    assert "PROVBIND · live log" in text and "LOG     k=6" in text
    out = io.StringIO()
    dl.follow(tmp_path / "none", False, keep_going=False, out=out)
    assert "PROVBIND · live log" in out.getvalue()                    # no run folder yet: just the banner
