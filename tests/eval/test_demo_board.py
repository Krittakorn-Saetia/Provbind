"""eval/demo_board.py: the audience board of the live demo (what we have, the steps, the log)."""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from alerts.log import ZERO, chain_hash
from eval import demo_board as db

HEX = "61" * 32
DIGEST = "sha256:" + HEX
LAYERS = ["sha256:" + c * 64 for c in "012345678"]
POD = "demo-app-7d9f8c6b5-x2k4q"
PIDS = {"controller": 4101, "node": 4102, "alerts": 4103, "trust": 4104, "falco": 4105}
MARKERS = {"controller": "controller.watch", "node": "node.run", "alerts": "alerts.run", "trust": "alerts.trust",
           "falco": "capture_falco.sh"}
ACTS = [("envelope", "PROVBIND checks the app's signed evidence and compiles its runtime envelope"),
        ("shell", "an operator runs 'ls /; cat /etc/hostname' in the container: legitimate, but unusual"),
        ("trust", "advisory MAL-2026-9001 names requestz-helper 0.1.0, while the app runs"),
        ("attack", "the dependency requestz-helper drops a program in /tmp and runs it; it edits /etc/passwd"),
        ("log", "the alert log verifies; one character changes; verification fails at that record")]
ANSI = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def t(s):
    return f"2026-12-02T08:{s}Z"


def at(s):
    return datetime.fromisoformat(t(s).replace("Z", "+00:00")).timestamp()


def low(path, when):
    return {"time": t(when), "image_digest": DIGEST, "class": "D_exec", "subclass": "outside_closure", "bucket": "low",
            "score": 30, "pod": POD, "chain_id": "c-1",
            "violated_clause": f"closure: {path}: declared in layer 1, but not reachable from the entrypoint",
            "attribution": {"layer": LAYERS[1], "package": "pkg:deb/debian/coreutils@9.1-1", "depth": 0,
                            "process_chain": ["/bin/sh", path]}}


TRUST = {"time": t("00:31.9"), "image_digest": DIGEST, "class": "trust", "subclass": "comp", "score": 70,
         "bucket": "high", "trust_reason": ["comp"], "latency_s": 1.684, "runtime_state": "conforming",
         "violated_clause": "comp: pkg:pypi/requestz-helper@0.1.0 has the malicious-package advisory MAL-2026-9001",
         "attribution": {"layer": LAYERS[6], "package": "pkg:pypi/requestz-helper@0.1.0", "depth": 2,
                         "process_chain": []}}
EXEC = {"time": t("00:44.2"), "image_digest": DIGEST, "class": "D_exec", "subclass": "undeclared",
        "bucket": "critical", "score": 90, "pod": POD, "chain_id": "c-7",
        "violated_clause": "file_set: /tmp/.x9: path is in no layer of the attested image",
        "attribution": {"layer": None, "package": None, "depth": None,
                        "process_chain": ["/usr/local/bin/python3.11", "/tmp/.x9"]}}
LOAD = {**EXEC, "class": "D_load", "score": 84}
WRITE = {"time": t("00:44.9"), "image_digest": DIGEST, "class": "D_write", "subclass": "declared_file",
         "bucket": "high", "score": 72, "pod": POD, "chain_id": "c-7",
         "violated_clause": "file_set: /etc/passwd: write to a file declared in layer 0; not under a mount",
         "attribution": {"layer": LAYERS[0], "package": "pkg:deb/debian/base-passwd@3.6.1", "depth": 0,
                         "process_chain": ["/usr/local/bin/python3.11", "/tmp/.x9"]}}
ALERTS = {"shell": [low("/usr/bin/ls", "00:15.2"), low("/usr/bin/cat", "00:15.3")], "trust": [TRUST],
          "attack": [LOAD, EXEC, WRITE]}
STARTS = ["00:02.0", "00:14.0", "00:30.0", "00:43.0", "00:56.0"]


def write_log(run, alerts):
    prev, lines = ZERO, []
    for k, a in enumerate(alerts, 1):
        h = chain_hash(prev, a)
        lines.append(json.dumps({"k": k, "prev": prev, "hash": h, "record": a}))
        prev = h
    (run / "log").mkdir(exist_ok=True)
    (run / "log" / "violations.jsonl").write_text("".join(line + "\n" for line in lines))


def make_run(tmp_path, done=5, running=None, alive=("controller", "node", "alerts", "trust", "falco")):
    """A run folder as `make live-demo` leaves it: steps 1..done finished (and `running` started)."""
    run = tmp_path / "run-demo"
    for d in ("contexts", "envelopes", "logs", "trust", "advisories"):
        (run / d).mkdir(parents=True, exist_ok=True)
    (run / "bindings.json").write_text(json.dumps({"c1": {
        "namespace": "demo", "pod": POD, "image_digest": DIGEST, "verified": True, "envelope_ready": True,
        "ref": f"localhost:5001/demo-app@{DIGEST}", "reason": "signature and both attestations verified"}}))
    (run / "contexts" / f"{HEX}.json").write_text(json.dumps({"checks": {
        "v_sig": True, "v_M": True, "v_C": True, "v_B": True, "v_P": True, "v_trans": True, "v_trust": True},
        "verify_ms": 1830.0}))
    (run / "envelopes" / f"{HEX}.json").write_text(json.dumps({
        "image": {"builder_id": "https://github.com/sf9-26/provbind/builders/local@v1",
                  "source_commit": "9f31ab2c4d5e6f708192a3b4", "rekor_log_index": 714283511},
        "layers": [{"index": i, "digest": d} for i, d in enumerate(LAYERS)],
        "files": {f"/f{i}": {} for i in range(5695)}, "packages": {f"p{i}": {} for i in range(109)},
        "closure": [f"/c{i}" for i in range(41)],
        "timings_ms": {"fetch": 2100, "union": 1500, "closure": 300, "sbom": 80, "owners": 400}}))
    steps = [{"time": t("00:01.0"), "event": "plan", "alerts_at": 0,
              "acts": [{"n": i, "act": a, "caption": c} for i, (a, c) in enumerate(ACTS, 1)],
              "settings": {"ATTACK": "update", "TRUST": "advisory", "POLICY_SET": "opt", "DEPLOY": "demo-app"}}]
    alerts = []
    for i, (act, caption) in enumerate(ACTS, 1):
        if i > done and i != running:
            break
        steps.append({"time": t(STARTS[i - 1]), "event": "start", "n": i, "act": act, "text": caption,
                      "alerts_at": len(alerts)})
        alerts += ALERTS.get(act, [])
        if i != running:
            minutes, secs = STARTS[i - 1].split(":")
            end = {"time": t(f"{minutes}:{float(secs) + 2:04.1f}"), "event": "done", "n": i, "act": act,
                   "ok": True, "alerts_at": len(alerts)}
            if act == "log":
                end["text"] = "one character changed in record k=4: the check fails there; the original log is restored"
            steps.append(end)
    (run / "logs" / "demo-steps.jsonl").write_text("".join(json.dumps(s) + "\n" for s in steps))
    (run / "alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts))
    write_log(run, alerts)
    if any(a["class"] == "trust" for a in alerts):
        (run / "advisories" / "requestz-helper.json").write_text(json.dumps({"id": "MAL-2026-9001", "affected": [
            {"package": {"ecosystem": "PyPI", "name": "requestz-helper"}, "versions": ["0.1.0"]}]}))
        (run / "trust" / f"{HEX}.json").write_text(json.dumps({"digest": DIGEST, "trusted": False, "failed": ["comp"]}))
    (run / "rec.jsonl").write_text("{}\n" * 18342 + '{"half')
    (run / "falco.jsonl").write_text("{}\n" * 14)
    (run / "demo.pids").write_text("".join(f"{n} {p}\n" for n, p in PIDS.items()))
    proc = tmp_path / "proc"
    for name in alive:
        (proc / str(PIDS[name])).mkdir(parents=True, exist_ok=True)
        (proc / str(PIDS[name]) / "cmdline").write_bytes(f"python3\0-m\0{MARKERS[name]}\0".encode())
    proc.mkdir(exist_ok=True)
    return run, proc


def board(run, proc, now="00:59.0", width=100, height=46, colour=False):
    state = db.State(run, db.Files(run), now=at(now), proc=proc)
    return db.render(state, width, height, colour)


def text(lines):
    return "\n".join(lines)


def test_what_we_have_lists_the_signed_evidence_the_envelope_and_the_services(tmp_path):
    out = text(board(*make_run(tmp_path)))
    assert "Signed image localhost:5001/demo-app@sha256:616161616161… · pod demo-app-7d9f8c6b5-x2k4q" in out
    assert "✓ signature  ✓ SBOM  ✓ provenance  ✓ Rekor log  ✓ signer trusted  ✓ manifest & config" in out
    assert "9 layers · 5,695 files · 109 packages · 41 programs in the closure · compiled in 4.4 s" in out
    assert "builder github.com/…/local@v1 · commit 9f31ab2c · Rekor entry 714283511" in out
    assert "✓ admission + envelope   ✓ runtime verifier   ✓ alerts + attribution   ✓ trust loop" in out
    assert "Tetragon (eBPF) · 18,342 events read · rate-limited policies" in out       # the half line is not counted
    assert "✓ Falco, rule-based · 14 alerts" in out
    assert "✗ NOT TRUSTED: advisory MAL-2026-9001 (requestz-helper 0.1.0)" in out
    assert "LIVE" in out.splitlines()[0]


def test_a_service_counts_only_while_its_pid_still_runs_that_service(tmp_path):
    run, proc = make_run(tmp_path, alive=("controller", "alerts"))
    (proc / str(PIDS["node"])).mkdir()
    (proc / str(PIDS["node"]) / "cmdline").write_bytes(b"sleep\x00600\x00")       # the PID now runs another program
    out = text(board(run, proc))
    assert "✓ admission + envelope   ✗ runtime verifier   ✓ alerts + attribution   ✗ trust loop" in out
    assert "✗ Falco" in out
    out = text(board(*make_run(tmp_path / "old", alive=())))
    assert "services stopped: an earlier run" in out.splitlines()[0] and "LIVE" not in out


def test_steps_show_what_is_done_running_and_next_with_their_results(tmp_path):
    out = text(board(*make_run(tmp_path, done=2, running=3), now="00:33.0"))
    assert "▶ Step 3 of 5: advisory MAL-2026-9001 names requestz-helper 0.1.0, while the app runs · 3 s" in out
    assert "✓ 1  envelope  PROVBIND checks the app's signed evidence" in out
    assert "→ verified; envelope compiled in 4.4 s with no training (5,695 files, 109 packages)" in out
    assert "✓ 2  shell" in out and "→ no alert · 2 logged as Low, not alerts" in out
    assert "▶ 3  trust" in out
    assert "→ trust withdrawn in 1.7 s: component advisory; the pod still behaves as signed" in out
    assert "· 4  attack" in out and "· 5  log" in out
    assert "ALERT · step 3, trust" in out and "TRUST       Trust withdrawn: component advisory" in out


def test_each_step_counts_only_the_alerts_written_while_it_ran(tmp_path):
    out = text(board(*make_run(tmp_path)))
    assert "→ 3 alerts, top: CRITICAL 90 Undeclared program executed: /tmp/.x9" in out
    assert "→ no alert · 2 logged as Low, not alerts" in out            # the shell step: not the attack's alerts
    assert "✓ All 5 steps done in 57 s" in out
    assert "ALERT · step 4, attack (the most severe of 3)" in out
    assert "CRITICAL  90  Undeclared program executed" in out
    assert "→ one character changed in record k=4: the check fails there; the original log is" in out


def test_the_log_shows_each_hash_with_the_one_before_and_verifies_the_chain(tmp_path):
    run, proc = make_run(tmp_path)
    out = text(board(run, proc))
    assert "LOG  6 records, each hashed with the one before it (#hash ← #previous)" in out
    assert "✓ the chain verifies: no record changed since it was logged" in out
    entries = [json.loads(line) for line in (run / "log" / "violations.jsonl").read_text().splitlines()]
    first, second = entries[0], entries[1]
    assert f"k=1   08:00:15  #{first['hash'][:8]} ← #00000000  LOW 30      logged, not an alert: /usr/bin/ls" in out
    assert f"#{second['hash'][:8]} ← #{first['hash'][:8]}" in out
    assert "HIGH 72     Signed image file modified: /etc/passwd" in out


def test_one_changed_character_breaks_the_chain_at_that_record_and_the_restore_heals_it(tmp_path):
    run, proc = make_run(tmp_path)
    log = run / "log" / "violations.jsonl"
    original = log.read_text()
    files = db.Files(run)
    state = lambda: db.State(run, files, now=at("00:59.0"), proc=proc)       # one Files, as the live board keeps
    assert "✓ the chain verifies" in text(db.render(state()))
    lines = original.splitlines()
    lines[3] = lines[3].replace("no layer of the attested", "no layer of the attestad")     # what tamper.sh does
    log.write_text("\n".join(lines) + "\n")
    out = text(db.render(state()))
    assert "✗ BROKEN at record k=4: changed after it was logged (stored hash ≠ hash now)" in out
    entry = json.loads(lines[3])
    now = chain_hash(entry["prev"], entry["record"])
    assert f"✗ k=4   08:00:44  #{entry['hash'][:8]} ≠ #{now[:8]}  CRITICAL 84 Undeclared code loaded" in out
    log.write_text(original)                                                  # restore_log
    assert "✓ the chain verifies" in text(db.render(state()))


def test_the_broken_record_stays_in_view_when_only_the_newest_fit(tmp_path):
    run, proc = make_run(tmp_path)
    alerts = [low(f"/usr/bin/p{i}", "00:15.2") for i in range(30)]
    write_log(run, alerts)
    log = run / "log" / "violations.jsonl"
    lines = log.read_text().splitlines()
    lines[2] = lines[2].replace("not reachable", "not reachablf")
    log.write_text("\n".join(lines) + "\n")
    out = board(run, proc, height=40)
    rows = [line for line in out if line.lstrip().startswith(("k=", "✗ k=", "…"))]
    assert rows[0].lstrip().startswith("✗ k=3") and rows[1].strip() == "…"
    assert rows[-1].lstrip().startswith("k=30")


def test_a_short_terminal_gets_one_line_per_step_then_loses_the_alert_card(tmp_path):
    run, proc = make_run(tmp_path)
    tall = text(board(run, proc, height=46))
    assert "→ verified" in tall and "ALERT · step 4" in tall
    short = board(run, proc, height=30)
    assert len(short) <= 30
    joined = text(short)
    assert "✓ 1  envelope  verified; envelope compiled in 4.4 s" in joined        # the result in place of the caption
    assert "ALERT ·" not in joined and "LOG" in joined and "k=6" in joined


def test_a_wide_terminal_shows_two_columns(tmp_path):
    out = board(*make_run(tmp_path), width=200, height=40)
    row = next(line for line in out if "THE DATA WE USED" in line)
    assert "│" in row and "ALERT · step 4, attack" in row
    assert any("WHAT WE HAVE" in line and "│" in line for line in out)
    assert any("Trust" in line and "k=" in line for line in out)                # the log beside what we have


def test_two_columns_add_the_data_we_used_from_the_repository(tmp_path):
    run, proc = make_run(tmp_path)
    out = text(board(run, proc, width=200, height=50))
    assert "Tested on    19 scenarios × 5 runs = 95 runs (D4): 40 runtime attacks, 25 trust problems, 30 benign" in out
    assert "Result       caught 50 of 65 attack and trust runs · flagged 0 of 30 benign · F1 0.87" in out
    assert "ML data      ML-A: 22 images, 46 features (D1) · ML-B: 514 windows, 20 features (D2)" in out
    assert "19 scenarios × 5 runs = 95 runs (D4): 40 attack, 25 trust, 30 benign" in text(board(run, proc, width=180))
    assert "THE DATA WE USED" not in text(board(run, proc, width=179))           # one column: no room


def test_a_narrow_column_gets_the_short_rows_instead_of_cut_ones(tmp_path):
    out = board(*make_run(tmp_path), width=180, height=50)
    left = {part.split()[0]: part for part in (line.split("│")[0] for line in out if "│" in line) if part.split()}
    assert "✓ signature ✓ SBOM ✓ provenance ✓ Rekor ✓ signer ✓ manifest+config" in left["Evidence"]
    assert "9 layers · 5,695 files · 109 packages · 41 programs · compiled in 4.4 s" in left["Envelope"]
    assert "✓ admission  ✓ runtime verifier  ✓ alerts  ✓ trust loop" in left["PROVBIND"]
    assert not any("…" in left[k] for k in ("Evidence", "Envelope", "PROVBIND"))
    full = text(board(*make_run(tmp_path / "wide"), width=200, height=50))       # room enough: the long rows
    assert "41 programs in the closure" in full and "✓ alerts + attribution" in full


def activity_of(run):
    from eval.demo_log import Log
    return [e for e in Log(run).poll() if e[1] in db.ACTIVITY]


def test_two_columns_show_the_services_activity_under_the_log(tmp_path):
    from tests.eval.test_demo_log import write_service_logs
    run, proc = make_run(tmp_path)
    write_service_logs(run)
    state = db.State(run, db.Files(run), now=at("00:59.0"), proc=proc)
    state.activity = activity_of(run)
    out = db.render(state, 200, 50, False)
    title = next(i for i, line in enumerate(out) if "ACTIVITY" in line)
    assert title > next(i for i, line in enumerate(out) if "LOG  6 records" in line)
    shown = text(line.split("│", 1)[-1] for line in out[title:])               # the right column
    assert "control watching pods in namespace demo" in shown
    assert "control ERROR: compiler exit 1: boom" in shown
    assert "verify  monitoring demo; run folder run-demo; 1 bindings" in shown
    assert "trust   WARNING: alr-3 trust withdrawn for 616161616161" in shown
    assert "falco   Terminal shell in container (Notice) · pod demo-app-7d9f8c6b5-x2k4q" in shown
    assert "STEP" not in shown and "LOG k=" not in shown                        # the board shows those itself
    assert sum("k=" in line.split("│", 1)[-1] for line in out) == 6             # every record still shows
    assert len(out) <= 50 and all(len(line) <= 200 for line in out)
    state.activity = []
    assert "nothing yet" in text(db.render(state, 200, 50, False))
    narrow = db.State(run, db.Files(run), now=at("00:59.0"), proc=proc)
    narrow.activity = activity_of(run)
    assert "ACTIVITY" not in text(db.render(narrow, 100, 46, False))           # one column: no room


def test_main_prints_one_frame_of_an_earlier_run_with_its_activity(tmp_path, capsys):
    from tests.eval.test_demo_log import write_service_logs
    run, _ = make_run(tmp_path)
    write_service_logs(run)
    assert db.main(["--run", str(run), "--width", "200", "--height", "50", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "ACTIVITY" in out and "control watching pods in namespace demo" in out


def test_a_process_that_ended_is_not_alive_even_before_it_is_reaped(tmp_path):
    proc = tmp_path / "proc"
    for pid, stat in ((101, "101 (python3) S 1 101"), (102, "102 (sleep) Z 1 102"), (103, "103 (a) b) R 1 103")):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "stat").write_text(stat)
    assert db.alive(101, proc) and db.alive(103, proc)
    assert not db.alive(102, proc) and not db.alive(104, proc)
    assert db.alive(os.getpid())


def test_follow_until_the_demo_ends_keeps_the_last_frame_and_the_hidden_cursor(tmp_path):
    import io
    import subprocess
    run, _ = make_run(tmp_path)
    demo = subprocess.Popen(["sleep", "0.3"])
    out = io.StringIO()
    try:
        assert db.follow(run, True, interval=0.05, until_pid=demo.pid, hold=0.2, out=out) is True
    finally:
        demo.wait()
    drawn = out.getvalue()
    assert drawn.startswith("\033[?25l\033[2J") and "All 5 steps done" in drawn
    assert not drawn.endswith("\033[?25h\n")                                   # the frame stays, the cursor hidden


def test_follow_shows_the_cursor_again_when_stopped(tmp_path, monkeypatch):
    import io
    run, _ = make_run(tmp_path)
    out = io.StringIO()

    def interrupt(_):
        raise KeyboardInterrupt
    monkeypatch.setattr(db.time, "sleep", interrupt)
    with pytest.raises(KeyboardInterrupt):
        db.follow(run, True, out=out)
    assert out.getvalue().endswith("\033[?25h\n")


def test_sigterm_stops_the_live_board_cleanly(tmp_path):
    import subprocess
    import sys
    import time
    run, _ = make_run(tmp_path)
    board_proc = subprocess.Popen([sys.executable, "-m", "eval.demo_board", "--run", str(run), "--follow"],
                                  cwd=Path(__file__).resolve().parents[2], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
    time.sleep(1.5)
    board_proc.terminate()
    out, err = board_proc.communicate(timeout=10)
    assert board_proc.returncode == 0, err.decode()                            # not killed by the signal
    assert b"PROVBIND" in out


@pytest.mark.parametrize("colour", [False, True])
def test_no_line_is_wider_and_no_board_taller_than_the_terminal(tmp_path, colour):
    run, proc = make_run(tmp_path)
    for width in (60, 80, 100, 140, 179, 180, 220):
        for height in (12, 24, 40, 60):
            out = board(run, proc, width=width, height=height, colour=colour)
            assert len(out) <= height
            assert all(len(ANSI.sub("", line)) <= width for line in out), (width, height)


def test_colour_marks_alerts_and_a_plain_board_has_no_escape_codes(tmp_path):
    run, proc = make_run(tmp_path)
    assert not any("\033" in line for line in board(run, proc))
    painted = text(board(run, proc, colour=True))
    assert "\033[1;91mCRITICAL" in painted and "\033[1;32m✓" in painted


def test_before_the_run_and_while_it_starts(tmp_path):
    missing = tmp_path / "run-demo"
    out = text(db.render(db.State(missing, db.Files(missing), now=at("00:00.0")), 100, 30))
    assert "Waiting for the run folder" in out and "no steps yet" in out and "waiting" in out.splitlines()[0]
    missing.mkdir()
    out = text(db.render(db.State(missing, db.Files(missing), now=at("00:00.0")), 100, 30))
    assert "Starting: PROVBIND restarts on a fresh run folder" in out
    assert "waiting for PROVBIND to see the app" in out and "not started" in out


def test_trust_reports_a_revoked_key_and_an_advisory_that_is_only_reported(tmp_path):
    run, proc = make_run(tmp_path, done=2)
    (run / "keystatus.json").write_text(json.dumps({"keys": {"sha256:ab": {"state": "revoked"}}}))
    (run / "trust" / f"{HEX}.json").write_text(json.dumps({"trusted": False, "failed": ["key"]}))
    assert "✗ NOT TRUSTED: signing key REVOKED" in text(board(run, proc))
    (run / "keystatus.json").unlink()
    (run / "trust" / f"{HEX}.json").write_text(json.dumps({"trusted": True, "failed": []}))
    (run / "advisories" / "requestz-helper.json").write_text(json.dumps({"id": "CVE-2026-0001", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "requestz-helper"}, "versions": ["0.1.0"]}]}))
    out = text(board(run, proc))
    assert "✓ trusted · signing key active · CVE-2026-0001 (requestz-helper 0.1.0) reported only" in out
    (run / "advisories" / "requestz-helper.json").write_text(json.dumps({"id": "MAL-2026-9001", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "requestz-helper"}}]}))       # before the loop's next check
    assert "✓ trusted · signing key active · advisory MAL-2026-9001 (requestz-helper)" in text(board(run, proc))


def test_an_image_that_failed_verification_shows_why_and_its_step_fails(tmp_path):
    run, proc = make_run(tmp_path, done=1)
    (run / "bindings.json").write_text(json.dumps({"c1": {"pod": POD, "image_digest": DIGEST, "verified": False,
                                                          "envelope_ready": False, "reason": "v_sig: no signatures found"}}))
    (run / "envelopes" / f"{HEX}.json").unlink()
    steps = (run / "logs" / "demo-steps.jsonl").read_text().replace('"ok": true', '"ok": false')
    (run / "logs" / "demo-steps.jsonl").write_text(steps)
    out = text(board(run, proc))
    assert "✗ none: the image failed verification (v_sig: no signatures found)" in out
    assert "✗ 1  envelope" in out and "→ NOT VERIFIED: v_sig: no signatures found" in out
    assert "· 2  shell" in out


def test_files_reread_a_file_only_when_it_changed_and_count_new_lines_only(tmp_path):
    run, _ = make_run(tmp_path)
    files = db.Files(run)
    first = files.json("bindings.json")
    assert files.json("bindings.json") is first                               # unchanged: not parsed again
    path = run / "bindings.json"
    tmp = run / "bindings.json.tmp"
    tmp.write_text(json.dumps({"c2": {"pod": "demo-app-new"}}))
    os.replace(tmp, path)                                                     # the controller writes by rename
    assert "c2" in files.json("bindings.json")
    assert files.count("rec.jsonl") == 18342
    with open(run / "rec.jsonl", "a") as f:
        f.write('"}\n{}\n')                                                    # the half line ends, one more
    assert files.count("rec.jsonl") == 18344
    (run / "rec.jsonl").write_text("{}\n")                                      # a new, shorter file
    assert files.count("rec.jsonl") == 1


def test_steps_follow_the_newest_plan(tmp_path):
    events = [{"event": "plan", "acts": [{"n": 1, "act": "envelope", "caption": "a"}]},
              {"event": "start", "n": 1, "act": "envelope"}, {"event": "done", "n": 1, "act": "envelope", "ok": True},
              None,
              {"event": "plan", "acts": [{"n": 1, "act": "attack", "caption": "b"}]},
              {"event": "start", "n": 1, "act": "attack"}]
    plan, acts = db.steps_of(events)
    assert plan["acts"][0]["act"] == "attack"
    assert acts[0]["start"] and acts[0]["done"] is None


def test_main_prints_one_frame(tmp_path, capsys):
    run, _ = make_run(tmp_path)
    assert db.main(["--run", str(run), "--width", "100", "--height", "40", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "WHAT WE HAVE" in out and "STEPS" in out and "LOG" in out
    assert len(out.splitlines()) <= 40
