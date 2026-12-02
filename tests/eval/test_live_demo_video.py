"""scripts/live-demo-video.sh: the live demo as a video of a minute or less, in one terminal (docs/LIVE-DEMO.md).

The real demo needs the cluster, so a stand-in writes a run folder's steps as scripts/live-demo.sh does."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tests.eval.test_live_demo import SETTINGS

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "live-demo-video.sh"
STAND_IN = '''
import json, os, sys, time
from datetime import datetime, timezone
from pathlib import Path
run = Path(os.environ["PROVBIND_RUN"])
print("stdin is a terminal" if sys.stdin.isatty() else "stdin is not a terminal")
print(" ".join(f"{k}={os.environ.get(k)}" for k in ("PAUSE", "LOG_HOLD_S", "FRESH", "AUTO")), flush=True)
time.sleep(0.4)
if run.exists():
    run.rename(run.with_name(run.name + ".before"))
(run / "logs").mkdir(parents=True)
def event(**e):
    e = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
         "alerts_at": 0, **e}
    with open(run / "logs" / "demo-steps.jsonl", "a") as f:
        f.write(json.dumps(e) + "\\n")
acts = [("envelope", "PROVBIND checks the app's signed evidence and compiles its runtime envelope"),
        ("trust", "advisory MAL-2026-9001 names requestz-helper 0.1.0, while the app runs")]
event(event="plan", acts=[{"n": i, "act": a, "caption": c} for i, (a, c) in enumerate(acts, 1)],
      settings={"DEPLOY": "demo-app", "NAMESPACE": "demo"})
(run / "logs" / "controller.log").write_text("[controller] INFO watching pods in namespace demo\\n")
for i, (a, c) in enumerate(acts, 1):
    time.sleep(0.3)
    event(event="start", n=i, act=a, text=c)
    time.sleep(0.3)
    event(event="done", n=i, act=a, ok=True)
print("done in 2 s")
'''


def video(tmp_path, *args, demo=STAND_IN, **env):
    """Run the script in a session of its own (no terminal: COLUMNS and LINES give its size)."""
    conf = tmp_path / "live-demo.conf"
    conf.write_text("")
    stand_in = tmp_path / "stand_in.py"
    stand_in.write_text(demo)
    full = {k: v for k, v in os.environ.items()
            if k not in SETTINGS and k not in ("COLUMNS", "LINES", "LOG_HOLD_S", "AUTO", "DATA_S", "HOLD_S",
                                               "FOLDER_S")}
    full.update({"PROVBIND_RUN": str(tmp_path / "run-demo"), "DEMO_CONF": str(conf), "COLUMNS": "200",
                 "LINES": "50", "FOLDER_S": "0", "DATA_S": "0", "HOLD_S": "0",
                 "VIDEO_DEMO_CMD": f"{sys.executable} {stand_in}",
                 **env})
    return subprocess.run([str(SCRIPT), *args], cwd=ROOT, env=full, capture_output=True, text=True, timeout=120,
                          stdin=subprocess.DEVNULL, start_new_session=True)


def old_run(tmp_path):
    """The folder the last run left, which the video must not show on the board."""
    run = tmp_path / "run-demo"
    (run / "logs").mkdir(parents=True)
    (run / "logs" / "demo-steps.jsonl").write_text(json.dumps(
        {"time": "2026-12-01T08:00:00Z", "event": "plan", "alerts_at": 0,
         "acts": [{"n": 1, "act": "envelope", "caption": "THE LAST RUN'S STEP"}]}) + "\n")
    os.utime(run / "logs" / "demo-steps.jsonl", (1_700_000_000, 1_700_000_000))


def test_the_video_shows_the_folders_and_the_data_then_follows_the_demo_on_the_board(tmp_path):
    old_run(tmp_path)
    r = video(tmp_path, "run", FOLDER_S="1")
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert out.index("THE DATASETS AS FILES") < out.index("1  THE EVALUATION SCENARIOS") \
        < out.index("PROVBIND · live demo")
    assert "ml/data/mlb/4ce219578835…/" in out and "detection_by_scenario.csv, as stored" in out
    assert "1  THE EVALUATION SCENARIOS" in out and "│ 2  ML-A'S CAPABILITY CORPUS" in out
    assert "THE LAST RUN'S STEP" not in out                                     # the board waits for the new run
    assert "All 2 steps done" in out and "THE DATA WE USED" in out and "ACTIVITY" in out
    assert "control watching pods in namespace demo" in out
    assert "s from the first screen to the last frame" in out.splitlines()[-1]
    assert all(len(line) <= 200 for line in out.splitlines())
    log = (tmp_path / "run-demo.video.log").read_text()
    assert "PAUSE=2 LOG_HOLD_S=4 FRESH=1 AUTO=0" in log and "done in 2 s" in log
    if shutil.which("script"):
        assert "stdin is a terminal" in log                                     # Falco's shell rule needs one


def test_settings_given_win_except_the_fresh_folder_and_the_pauses(tmp_path):
    r = video(tmp_path, "run", PAUSE="3", LOG_HOLD_S="5", FRESH="0", AUTO="1")
    assert r.returncode == 0, r.stderr
    assert "THE DATASETS AS FILES" not in r.stdout                              # FOLDER_S=0 leaves it out
    assert "PAUSE=3 LOG_HOLD_S=5 FRESH=1 AUTO=0" in (tmp_path / "run-demo.video.log").read_text()


def test_a_small_terminal_stops_it_before_anything_runs(tmp_path):
    r = video(tmp_path, "run", COLUMNS="160", LINES="40")
    assert r.returncode == 2
    assert "the terminal is 160×40; the video needs 180×45 or more" in r.stderr and "F11" in r.stderr
    assert not (tmp_path / "run-demo.video.log").exists() and not (tmp_path / "run-demo").exists()


def test_a_setting_it_cannot_use_stops_it_before_anything_runs(tmp_path):
    r = video(tmp_path, "run", DATA_S="soon")
    assert r.returncode == 2 and "DATA_S=soon: use a whole number" in r.stderr
    r = video(tmp_path, "run", FOLDER_S="-1")
    assert r.returncode == 2 and "FOLDER_S=-1: use a whole number" in r.stderr
    r = video(tmp_path, "run", PAUSE="fast")                                    # checked by scripts/live-demo.sh
    assert r.returncode == 2 and "PAUSE=fast: use a number of seconds, or enter" in r.stderr
    assert not (tmp_path / "run-demo.video.log").exists()


def test_a_demo_that_fails_is_reported_with_the_end_of_its_output(tmp_path):
    r = video(tmp_path, "run", demo='print("the app has no envelope"); raise SystemExit(3)\n')
    assert r.returncode == 3
    assert "the demo stopped with status 3" in r.stderr and "the app has no envelope" in r.stderr


def test_check_says_whether_the_terminal_is_big_enough(tmp_path):
    def check_size(cols, rows):
        return subprocess.run(["bash", "-c", f'source "{SCRIPT}" && check_size'], cwd=ROOT, capture_output=True,
                              text=True, timeout=30, start_new_session=True,
                              env={**os.environ, "COLUMNS": cols, "LINES": rows})
    r = check_size("200", "50")
    assert r.returncode == 0 and "✓ the terminal is 200×50: big enough for the video (180×45 or more)" in r.stdout
    r = check_size("200", "40")
    assert r.returncode == 1 and "! the terminal is 200×40: the video needs 180×45 or more" in r.stdout


def test_help_prints_the_header():
    r = subprocess.run([str(SCRIPT), "help"], cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "scripts/live-demo-video.sh check" in r.stdout
    assert subprocess.run([str(SCRIPT), "nonsense"], cwd=ROOT, capture_output=True, timeout=30).returncode == 2
