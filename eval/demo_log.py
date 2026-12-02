"""The live log for the audience of the live demo (docs/LIVE-DEMO.md): everything PROVBIND writes, as it writes it.

    python -m eval.demo_log --run ./run-demo --follow      # live, scrolling (make live-demo-log)
    python -m eval.demo_log --run ./run-demo               # what an earlier run wrote, then stop

One line per entry, newest at the bottom, from five places in the run folder:

  STEP     the demo's steps, as scripts/live-demo.sh records them (logs/demo-steps.jsonl)
  control  the admission controller: images verified, pods bound, envelopes compiled (logs/controller.log)
  verify   the runtime verifier: envelopes loaded, events checked (logs/node.log)
  alerts   the alert engine (logs/alerts.log)
  trust    the trust loop: trust withdrawn or restored, advisories reported (logs/trust.log)
  LOG      each record of the hash-chained alert log, with its number k, its hash and the hash before it
           (log/violations.jsonl), and a CHECK line whenever the chain stops or starts verifying
  falco    Falco's alerts for the demo app, for comparison (falco.jsonl)

The alert engine's one line per alert is left out: the LOG line is the same alert, with its hash. The
services' lines carry no time of their own: they show the time they appeared, and lines that were there
before the screen started show none. A new run folder (each make live-demo) starts the log over. Long
lines wrap once. It only reads.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import textwrap
import time
from datetime import datetime
from pathlib import Path

from alerts.verify_log import verify_file
from eval.demo_board import alert_label, alert_what, is_low
from eval.demo_view import COLOURS, RESET, Layers, package_name

STYLES = {**COLOURS, "step": "\033[1;97m", "control": "\033[36m", "verify": "\033[34m", "alerts": "\033[35m",
          "trust": "\033[1;95m",
          "log": "\033[33m", "falco": "\033[2m", "ok": "\033[1;32m", "bad": "\033[1;91m", "plain": ""}
LEVEL = re.compile(r"^\[(?P<name>[\w.-]+)\]\s+(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+(?P<msg>.*)$")
NODE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+\s+(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+"
                  r"(?P<name>[\w.]+):\s*(?P<msg>.*)$")
PER_ALERT = re.compile(r"^alr-\d+\s")          # the alert engine's line per alert: the LOG line shows it


def paint(text: str, style: str, colour: bool) -> str:
    return f"{STYLES[style]}{text}{RESET}" if colour and STYLES.get(style) else text


def clock(value=None) -> str:
    if value is None:
        return datetime.now().strftime("%H:%M:%S")
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return "--:--:--"


class Tail:
    """New complete lines of one file, from where the last call stopped; starts over if the file is replaced."""

    def __init__(self, path: Path):
        self.path, self.inode, self.offset = path, None, 0

    def read(self) -> list[str]:
        try:
            st = self.path.stat()
        except OSError:
            return []
        if self.inode != st.st_ino or st.st_size < self.offset:
            self.inode, self.offset = st.st_ino, 0
        if st.st_size <= self.offset:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read()
        end = data.rfind(b"\n") + 1
        self.offset += end
        return [raw.decode("utf-8", "replace") for raw in data[:end].split(b"\n")[:-1]]


def service_line(source: str, line: str) -> tuple[str, str, str] | None:
    """(source, level, message) of one service log line, or None for a line the audience need not see."""
    text = line.rstrip()
    if not text.strip():
        return None
    m = LEVEL.match(text) or NODE.match(text)
    level, msg = (m.group("level"), m.group("msg")) if m else ("INFO", text)
    if level == "DEBUG":
        return None
    if source == "alerts" and PER_ALERT.match(msg):           # the alert engine's line per alert
        return None
    return source, level, msg


def record_line(entry: dict, layers: Layers) -> str:
    a = entry.get("record") if isinstance(entry.get("record"), dict) else {}
    label = alert_label(a)[0]
    bits = [alert_what(a)]
    attr = a.get("attribution") or {}
    if attr.get("layer"):
        where = layers.lookup(a.get("image_digest"), attr["layer"])
        bits.append(f"layer {where[0]} of {where[1]}" if where else f"layer {str(attr['layer']).split(':')[-1][:12]}")
    if attr.get("package"):
        bits.append(f"package {package_name(attr['package'])}")
    return (f"k={entry.get('k')} #{str(entry.get('hash'))[:8]} ← #{str(entry.get('prev'))[:8]}  "
            f"{label}  " + " · ".join(bits))


def step_line(e: dict) -> tuple[str, str] | None:
    event = e.get("event")
    if event == "plan":
        acts = [a.get("act") for a in e.get("acts") or [] if isinstance(a, dict)]
        return "step", f"the demo will run {len(acts)} steps: {', '.join(map(str, acts))}"
    if event == "start":
        return "step", f"▶ step {e.get('n')} {e.get('act')}: {e.get('text') or ''}".rstrip(": ")
    if event == "done":
        ok = e.get("ok") is not False
        return ("ok" if ok else "bad"), (f"{'✓' if ok else '✗'} step {e.get('n')} {e.get('act')} "
                                         f"{'done' if ok else 'failed'}" + (f": {e['text']}" if e.get("text") else ""))
    return None


class Log:
    """Everything new in the run folder since the last call, as (time, source, style, text) lines."""

    SERVICES = (("control", "logs/controller.log"), ("verify", "logs/node.log"),
                ("alerts", "logs/alerts.log"), ("trust", "logs/trust.log"))

    def __init__(self, run: Path, namespace: str = "demo", pod_prefix: str = "demo-app", stamp=None):
        self.run = Path(run)
        self.stamp = stamp or (lambda: clock())        # the time of a line that carries none
        self.first = True                              # the first poll reads what was there before: no time
        self.namespace, self.pod_prefix = namespace, pod_prefix
        self.steps = Tail(self.run / "logs" / "demo-steps.jsonl")
        self.services = [(name, Tail(self.run / rel)) for name, rel in self.SERVICES]
        self.records = Tail(self.run / "log" / "violations.jsonl")
        self.falco = Tail(self.run / "falco.jsonl")
        self.seen_k: set = set()
        self.chain = None                                # (ok, first_bad) last shown
        self.layers = Layers(self.run)

    def poll(self) -> list[tuple[str, str, str, str]]:
        out = []
        for raw in self.steps.read():
            e = _json(raw)
            line = step_line(e) if e else None
            if line:
                out.append((clock(e.get("time")), "STEP", line[0], line[1]))
        now = " " * 8 if self.first else self.stamp()
        for name, tail in self.services:
            for raw in tail.read():
                parsed = service_line(name, raw)
                if parsed:
                    _, level, msg = parsed
                    style = "bad" if level in ("ERROR", "CRITICAL") else name
                    out.append((now, name, style, (f"{level}: " if level != "INFO" else "") + msg))
        for raw in self.records.read():
            entry = _json(raw)
            if not entry or entry.get("k") in self.seen_k:   # a restored log is read again: show each k once
                continue
            self.seen_k.add(entry.get("k"))
            a = entry.get("record") if isinstance(entry.get("record"), dict) else {}
            style = "low" if is_low(a) else "trust" if a.get("class") == "trust" else \
                str(a.get("bucket") or "log").lower()
            out.append((clock(a.get("time")), "LOG", style if style in STYLES else "log", record_line(entry, self.layers)))
        for raw in self.falco.read():
            e = _json(raw)
            f = (e or {}).get("output_fields") or {}
            if not e or str(f.get("k8s.ns.name") or "") != self.namespace \
                    or not str(f.get("k8s.pod.name") or "").startswith(self.pod_prefix):
                continue
            out.append((clock(e.get("time")), "falco", "falco",
                        f"{e.get('rule')} ({e.get('priority')}) · pod {f.get('k8s.pod.name')}"))
        out += self.check()
        self.first = False
        return out

    def check(self) -> list[tuple[str, str, str, str]]:
        """A CHECK line whenever the chain starts or stops verifying (the log act changes one record)."""
        path = self.run / "log" / "violations.jsonl"
        if not path.exists():
            return []
        result = verify_file(path)
        state = (result.ok, result.first_bad)
        if state == self.chain or (self.chain is None and result.ok):
            self.chain = state
            return []
        self.chain = state
        if result.ok:
            return [(self.stamp(), "CHECK", "ok", f"✓ the log verifies again: {result.records} records, "
                                                  f"each hash matches its record")]
        return [(self.stamp(), "CHECK", "bad", f"✗ BROKEN at record k={result.first_bad}: {result.reason}")]


def _json(raw: str) -> dict | None:
    try:
        item = json.loads(raw)
    except ValueError:
        return None
    return item if isinstance(item, dict) else None


def format_line(when: str, source: str, style: str, text: str, width: int, colour: bool) -> str:
    """One entry: time, source, text; a long text wraps once under itself, then ends in an ellipsis."""
    head = f"{when}  {source:<7} "
    room = max(width - len(head), 20)
    parts = textwrap.wrap(text, room, break_on_hyphens=False) or [""]
    if len(parts) > 2:
        parts = [parts[0], parts[1][:room - 1].rstrip() + "…"]
    lines = [paint(head, "dim", colour) + paint(parts[0], style, colour)]
    lines += [" " * len(head) + paint(part, style, colour) for part in parts[1:]]
    return "\n".join(lines)


def banner(run: Path, width: int, colour: bool) -> list[str]:
    legend = ("STEP the demo · control admission · verify runtime checks · trust the trust loop · "
              "LOG the hash-chained alert log · falco for comparison")
    return ([paint(f" PROVBIND · live log · {run}", "head", colour)]
            + [paint(line, "dim", colour) for line in textwrap.wrap(legend, max(width - 1, 40), initial_indent=" ",
                                                                    subsequent_indent=" ", break_on_hyphens=False)]
            + [paint("─" * min(width, 120), "dim", colour)])


def follow(run: Path, colour: bool, interval: float = 0.3, keep_going: bool = True, out=None,
           namespace: str = "demo", pod_prefix: str = "demo-app") -> None:
    out = out or sys.stdout
    width = shutil.get_terminal_size((110, 40)).columns
    log, inode = None, "none"
    for line in banner(run, width, colour):
        print(line, file=out)
    while True:
        try:
            ino = os.stat(run).st_ino
        except OSError:
            ino = None
        if ino != inode:
            if log is not None:
                print(paint(f"──── a new run: {run} " + "─" * 20, "dim", colour), file=out)
            log, inode = (Log(run, namespace, pod_prefix) if ino is not None else None), ino
        if log is not None:
            width = shutil.get_terminal_size((110, 40)).columns
            for when, source, style, text in log.poll():
                print(format_line(when, source, style, text, width, colour), file=out, flush=True)
        if not keep_going:
            return
        time.sleep(interval)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.demo_log", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", default=os.environ.get("PROVBIND_RUN", "./run-demo"),
                    help="run folder (default $PROVBIND_RUN or ./run-demo)")
    ap.add_argument("--follow", action="store_true", help="keep showing new lines (the live log)")
    ap.add_argument("--namespace", default="demo", help="Falco: only the app in this namespace (default demo)")
    ap.add_argument("--pod-prefix", default="demo-app", help="Falco: only pods named this* (default demo-app)")
    ap.add_argument("--no-color", action="store_true", help="plain text")
    args = ap.parse_args(argv)
    colour = sys.stdout.isatty() and not args.no_color
    follow(Path(args.run), colour, keep_going=args.follow, namespace=args.namespace, pod_prefix=args.pod_prefix)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
