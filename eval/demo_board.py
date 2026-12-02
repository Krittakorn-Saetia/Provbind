"""The audience board for the live demo (docs/LIVE-DEMO.md): what we have, the steps, and the log.

    python -m eval.demo_board --run ./run-demo --follow       # live, beside scripts/live-demo.sh
    python -m eval.demo_board --run ./run-demo.<date-time>    # one frame: an earlier run as it ended
    scripts/live-demo-video.sh                                # the one-minute video: --follow --until-pid

One full screen, redrawn twice a second from the run folder:

- WHAT WE HAVE: the signed image and the evidence checked for it, the envelope compiled from that
  evidence, PROVBIND's services and the sensor feeding them, the trust feeds and the image's trust.
- STEPS: this run's acts, as scripts/live-demo.sh records them in logs/demo-steps.jsonl, each with
  its result: done, running, or still to come.
- ALERT: the most severe alert of the latest step that raised one, as on the alert screen
  (eval/demo_view.py), with the layer and package it comes from.
- LOG: the newest records of the hash-chained alert log, log/violations.jsonl, each with its hash and
  the hash before it. The board checks the chain itself, so a changed record shows at once.

From 180 columns the board uses two columns and adds two parts, for the one-minute video:

- THE DATA WE USED: what PROVBIND was tested on and its result, and the two training sets, in three
  lines (eval/demo_data.py has them in full).
- ACTIVITY: the newest lines PROVBIND's services wrote, and Falco's alerts for the app, as on the
  live log (eval/demo_log.py).

It fits the terminal: at 100 columns and 40 rows everything but those two shows; on fewer rows the
steps take one line each and then the alert is left out. It only reads the run folder.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import sys
import textwrap
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from alerts.log import ZERO, chain_hash
from alerts.verify_log import verify_file
from eval.demo_data import matching_set, summary, window_sets
from eval.demo_view import COLOURS as CARD_COLOURS, RESET, Layers, card, clause_parts, title_of

# the live log's sources (eval/demo_log.py), coloured the same on the board's ACTIVITY part
SOURCE_COLOURS = {"control": "\033[36m", "verify": "\033[34m", "alerts": "\033[35m", "falco": "\033[2m"}
COLOURS = {**CARD_COLOURS, **SOURCE_COLOURS, "ok": "\033[1;32m", "bad": "\033[1;91m", "run": "\033[1;93m",
           "title": "\033[1;96m", "label": "\033[36m", "now": "\033[1;97m", "plain": ""}
ANSI = re.compile(r"\033\[[0-9;?]*[A-Za-z]")
STEPS_FILE = Path("logs") / "demo-steps.jsonl"
WIDE = 180                                   # columns from which the board uses two columns
ACTIVITY = ("control", "verify", "alerts", "trust", "falco")     # the live log's lines the ACTIVITY part shows

SERVICES = (("controller", "controller.watch", "admission + envelope"),
            ("node", "node.run", "runtime verifier"),
            ("alerts", "alerts.run", "alerts + attribution"),
            ("trust", "alerts.trust", "trust loop"))
FALCO_MARKER = "capture_falco"
CHECKS = (("v_sig", "signature"), ("v_B", "SBOM"), ("v_P", "provenance"), ("v_trans", "Rekor log"),
          ("v_trust", "signer trusted"))
BAD_KEY_STATES = ("revoked", "disabled", "compromised")
TRUST_REASONS = {"key": "signing key revoked", "comp": "component advisory", "builder": "builder denied",
                 "trans": "transparency record broken"}
SHORT_CHECKS = {"Rekor log": "Rekor", "signer trusted": "signer", "manifest & config": "manifest+config"}
SHORT_SERVICES = {"controller": "admission", "node": "runtime verifier", "alerts": "alerts", "trust": "trust loop"}


# --- lines made of styled segments, so widths are counted without escape codes -----------------------
def seg(text, style: str = "plain") -> tuple[str, str]:
    return (str(text), style)


def visible(line: list) -> int:
    return sum(len(t) for t, _ in line)


def fit(line: list, width: int) -> list:
    """The line cut to width visible characters, ending in an ellipsis when cut."""
    if visible(line) <= width:
        return line
    out, left = [], max(width - 1, 0)
    for text, style in line:
        if left <= 0:
            break
        out.append((text[:left], style))
        left -= len(text[:left])
    out.append(("…", "dim"))
    return out


def pad(line: list, width: int) -> list:
    line = fit(line, width)
    return line + [(" " * (width - visible(line)), "plain")]


def paint(line: list, colour: bool) -> str:
    if not colour:
        return "".join(t for t, _ in line)
    return "".join(f"{COLOURS[s]}{t}{RESET}" if COLOURS.get(s) and t.strip() else t for t, s in line)


def strip(text: str) -> str:
    return ANSI.sub("", text)


# --- reading the run folder ----------------------------------------------------------------------------
def parse(raw) -> dict | None:
    try:
        item = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return item if isinstance(item, dict) else None


class Files:
    """The run folder's files, each read again only when it changed (inode, size and modification time)."""

    def __init__(self, run: Path):
        self.run = Path(run)
        self._cache: dict = {}
        self._counts: dict = {}
        self.layers = Layers(self.run)          # layer numbers for the alert card, read once per image

    def _key(self, path: Path):
        try:
            st = path.stat()
        except OSError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns)

    def _cached(self, rel, read, default):
        path = self.run / rel
        key = self._key(path)
        if key is None:
            self._cache.pop(path, None)
            return default
        hit = self._cache.get(path)
        if hit and hit[0] == key:
            return hit[1]
        try:
            value = read(path)
        except OSError:
            return default
        self._cache[path] = (key, value)
        return value

    def json(self, rel, default=None):
        value = self._cached(rel, lambda p: parse(p.read_bytes()), None)
        return default if value is None else value

    def jsonl(self, rel, cache: bool = True) -> list:
        """One item per complete line, in order: the parsed object, or None for a line that is not one.
        cache=False reads it every time: a file rewritten in place within one clock tick keeps its size
        and modification time (the log act changes one character of the log, then restores it)."""
        def read(path):
            data = path.read_bytes()
            return [parse(raw) for raw in data[:data.rfind(b"\n") + 1].split(b"\n")[:-1]]
        if not cache:
            try:
                return read(self.run / rel)
            except OSError:
                return []
        return self._cached(rel, read, [])

    def count(self, rel) -> int:
        """Complete lines in a file that only grows, counting only the new bytes at each call."""
        path = self.run / rel
        try:
            st = path.stat()
        except OSError:
            self._counts.pop(path, None)
            return 0
        ino, offset, n = self._counts.get(path, (st.st_ino, 0, 0))
        if ino != st.st_ino or st.st_size < offset:
            offset, n = 0, 0
        if st.st_size > offset:
            with open(path, "rb") as f:
                f.seek(offset)
                data = f.read()
            end = data.rfind(b"\n") + 1
            n += data[:end].count(b"\n")
            offset += end
        self._counts[path] = (st.st_ino, offset, n)
        return n

    def glob_json(self, pattern: str) -> list[dict]:
        out = []
        for path in sorted(self.run.glob(pattern)):
            item = self.json(path.relative_to(self.run))
            if isinstance(item, dict):
                out.append(item)
        return out


def services(run: Path, proc: Path = Path("/proc")) -> dict[str, bool]:
    """name -> running, for the services this run folder's demo started (demo.pids). A saved PID only
    counts while it still belongs to that service, as in scripts/live-demo.sh."""
    markers = {name: marker for name, marker, _ in SERVICES} | {"falco": FALCO_MARKER}
    out: dict[str, bool] = {}
    try:
        lines = (Path(run) / "demo.pids").read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        name, _, pid = line.strip().partition(" ")
        if name not in markers or not pid.strip().isdigit():
            continue
        try:
            cmd = (proc / pid.strip() / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            cmd = ""
        out[name] = out.get(name, False) or markers[name] in cmd
    return out


def binding(bindings, prefix: str) -> dict | None:
    """The newest binding of a pod named prefix*, preferring one with its envelope ready."""
    found = [b for b in (bindings.values() if isinstance(bindings, dict) else []) if isinstance(b, dict)
             and str(b.get("pod", "")).startswith(prefix)
             and not (prefix == "demo-app" and str(b.get("pod", "")).startswith("demo-app-unsigned"))]
    ready = [b for b in found if b.get("envelope_ready")]
    return (ready or found or [None])[-1]


def hex_of(digest) -> str:
    return str(digest or "").split(":", 1)[-1]


def seconds(value) -> float | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def is_low(a: dict) -> bool:
    return a.get("class") != "trust" and str(a.get("bucket") or "low").lower() == "low"


def steps_of(events: list) -> tuple[dict | None, list[dict]]:
    """The newest plan and, for each of its acts, its latest start and done events."""
    plan, at = None, 0
    for i, e in enumerate(events):
        if isinstance(e, dict) and e.get("event") == "plan":
            plan, at = e, i
    if plan is None:
        return None, []
    acts = [{**a, "start": None, "done": None} for a in plan.get("acts") or [] if isinstance(a, dict)]
    by_n = {a.get("n"): a for a in acts}
    for e in events[at + 1:]:
        a = by_n.get(e.get("n")) if isinstance(e, dict) else None
        if a is None:
            continue
        if e.get("event") == "start":
            a["start"], a["done"] = e, None
        elif e.get("event") == "done":
            a["done"] = e
    return plan, acts


class State:
    """Everything the board shows, read from the run folder at one moment."""

    def __init__(self, run: Path, files: Files, now: float | None = None, proc: Path = Path("/proc"),
                 pod_prefix: str | None = None):
        self.run, self.now = Path(run), time.time() if now is None else now
        self.exists = self.run.is_dir()
        self.services = services(self.run, proc) if self.exists else {}
        self.plan, self.acts = steps_of(files.jsonl(STEPS_FILE)) if self.exists else (None, [])
        settings = (self.plan or {}).get("settings") or {}
        self.settings = settings if isinstance(settings, dict) else {}
        self.prefix = pod_prefix or self.settings.get("DEPLOY") or "demo-app"
        self.alerts = files.jsonl("alerts.jsonl") if self.exists else []
        bindings = files.json("bindings.json", {}) if self.exists else {}
        self.app = binding(bindings, self.prefix)
        digest = (self.app or {}).get("image_digest")
        self.context = files.json(f"contexts/{hex_of(digest)}.json", {}) if digest else {}
        self.envelope = files.json(f"envelopes/{hex_of(digest)}.json", {}) if digest else {}
        self.trust = files.json(f"trust/{hex_of(digest)}.json", {}) if digest else {}
        self.keys = files.json("keystatus.json", {}) if self.exists else {}
        self.advisories = files.glob_json("advisories/*.json") if self.exists else []
        self.events = files.count("rec.jsonl") if self.exists else 0
        self.falco = files.count("falco.jsonl") if self.exists else 0
        self.log = files.jsonl("log/violations.jsonl", cache=False) if self.exists else []
        log_path = self.run / "log" / "violations.jsonl"
        self.chain = verify_file(log_path) if self.log else None
        self.layers = files.layers
        self.activity: list | None = None     # (time, source, style, text) lines from eval/demo_log.Log

    @property
    def live(self) -> bool:
        return any(self.services.get(name) for name, _, _ in SERVICES)


# --- the parts of the board ------------------------------------------------------------------------------
class Raw(str):
    """A line already painted (an alert card from eval/demo_view.py), shown as it is."""


def mark(ok) -> tuple[str, str]:
    return seg("✓", "ok") if ok else seg("✗", "bad")


def short_builder(builder: str) -> str:
    """https://github.com/sf9-26/provbind/builders/local@v1 -> github.com/…/local@v1"""
    text = str(builder)
    if "://" in text:
        host, _, path = text.split("://", 1)[1].partition("/")
        return f"{host}/…/{path.rsplit('/', 1)[-1]}" if "/" in path else text.split("://", 1)[1]
    return text


def short_ref(ref: str) -> str:
    """localhost:5001/demo-app@sha256:6105d6cc76af…: the digest cut to 12 characters."""
    name, at, digest = str(ref).partition("@")
    return f"{name}@{digest[:19]}…" if at and len(digest) > 19 else str(ref)


def compile_seconds(env: dict) -> float:
    return sum(v for v in (env.get("timings_ms") or {}).values() if isinstance(v, (int, float))) / 1000


def section(title: str, note: str = "") -> list:
    return [seg(f" {title}", "title")] + ([seg(f"  {note}", "dim")] if note else [])


def what_we_have(s: State, width: int = 200) -> list[list]:
    rows = [section("WHAT WE HAVE")]

    def row(label, *parts, short=None):
        """One row; `short` builds the parts again in fewer characters, for a column narrower than the row."""
        line = [seg(f" {label:<13}", "label"), *parts]
        if short is not None and visible(line) > width:
            line = [seg(f" {label:<13}", "label"), *short()]
        rows.append(line)

    if not s.app:
        row("Signed image", seg("waiting for PROVBIND to see the app…", "dim"))
    else:
        ref = s.app.get("ref") or (s.envelope.get("image") or {}).get("ref") or s.app.get("image_digest")
        row("Signed image", seg(short_ref(ref)), seg(f" · pod {s.app.get('pod')}", "dim"))
        checks = s.context.get("checks") or {}
        items = [(checks[key], name) for key, name in CHECKS if checks.get(key) is not None]
        both = [checks.get(k) for k in ("v_M", "v_C") if checks.get(k) is not None]
        if both:
            items.append((all(both), "manifest & config"))

        def evidence(gap="  ", names=None):
            parts = []
            for i, (ok, name) in enumerate(items):
                parts += ([seg(gap)] if i else []) + [mark(ok), seg(f" {(names or {}).get(name, name)}")]
            return parts or [seg("being checked…", "dim")]
        row("Evidence", *evidence(), short=lambda: evidence(" ", SHORT_CHECKS))
        env = s.envelope
        if env:
            counts = (f"{len(env.get('layers') or [])} layers · {len(env.get('files') or {}):,} files · "
                      f"{len(env.get('packages') or {}):,} packages · {len(env.get('closure') or [])} programs")
            took = f" · compiled in {compile_seconds(env):.1f} s"
            row("Envelope", seg(counts + " in the closure"), seg(took, "dim"),
                short=lambda: [seg(counts), seg(took, "dim")])
            image = env.get("image") or {}
            who = [f"builder {short_builder(image['builder_id'])}" if image.get("builder_id") else "",
                   f"commit {str(image['source_commit'])[:8]}" if image.get("source_commit") else "",
                   f"Rekor entry {image['rekor_log_index']}" if image.get("rekor_log_index") is not None else ""]
            if any(who):
                row("Provenance", seg(" · ".join(w for w in who if w)))
        elif s.app.get("verified") is False:
            row("Envelope", mark(False), seg(f" none: the image failed verification ({s.app.get('reason')})", "bad"))
        else:
            row("Envelope", seg("being compiled…", "dim"))
    if s.services:
        def running(gap, labels):
            parts = []
            for name, _, label in SERVICES:
                if name in s.services:
                    parts += ([seg(gap)] if parts else []) + [mark(s.services[name]), seg(f" {labels.get(name, label)}")]
            return parts
        row("PROVBIND", *running("   ", {}), short=lambda: running("  ", SHORT_SERVICES))
    else:
        row("PROVBIND", seg("not started (make live-demo starts it)", "dim"))
    policy = {"opt": "rate-limited policies", "orig": "unfiltered policies"}.get(s.settings.get("POLICY_SET", ""), "")
    row("Sensor", seg("Tetragon (eBPF)"), seg(f" · {s.events:,} events read" + (f" · {policy}" if policy else ""), "dim"))
    if "falco" in s.services:
        row("Compared to", mark(s.services["falco"]), seg(" Falco, rule-based"), seg(f" · {s.falco:,} alerts", "dim"))
    rows.append([seg(f" {'Trust':<13}", "label"), *trust_parts(s)])
    return rows


def advisories_of(s: State) -> list[tuple[str, str]]:
    """(id, "package version") of each advisory in the trust loop's feed."""
    out = []
    for doc in s.advisories:
        for aff in doc.get("affected") or []:
            pkg = (aff or {}).get("package") or {}
            versions = (aff or {}).get("versions") or []
            out.append((str(doc.get("id")), f"{pkg.get('name')} {' '.join(map(str, versions[:1]))}".strip()))
    return out


def trust_parts(s: State) -> list:
    """The image's trust and why: the signing key's state and the advisories in the feed."""
    keys = s.keys.get("keys", s.keys) if isinstance(s.keys, dict) else {}
    states = [str(v.get("state", "active")).lower() for v in (keys.values() if isinstance(keys, dict) else [])
              if isinstance(v, dict)]
    bad_key = next((st for st in states if st in BAD_KEY_STATES), None)
    advisories = advisories_of(s)
    malicious = [(i, p) for i, p in advisories if i.upper().startswith("MAL-")]
    other = [(i, p) for i, p in advisories if not i.upper().startswith("MAL-")]
    if s.trust and s.trust.get("trusted") is False:
        why = []
        for reason in s.trust.get("failed") or []:
            if reason == "comp" and malicious:
                why.append("; ".join(f"advisory {i} ({p})" for i, p in malicious))
            elif reason == "key" and bad_key:
                why.append(f"signing key {bad_key.upper()}")
            else:
                why.append(TRUST_REASONS.get(reason, reason))
        parts = [mark(False), seg(" NOT TRUSTED: " + ("; ".join(why) or "a trust check failed"), "bad")]
    elif s.app and s.app.get("verified"):
        parts = [mark(True), seg(" trusted"), seg(" · signing key " + (bad_key.upper() if bad_key else "active"))]
        if not advisories:
            parts.append(seg(" · no advisory"))
        parts += [seg(f" · advisory {i} ({p})", "bad") for i, p in malicious]       # until the loop's next check
        parts += [seg(f" · {i} ({p}) reported only", "dim") for i, p in other]      # not MAL-: trust stays
    else:
        parts = [seg("not checked yet", "dim")]
    return parts


def alert_label(a: dict) -> tuple[str, str]:
    if a.get("class") == "trust":
        return seg("TRUST", "trust")
    bucket = str(a.get("bucket") or "low").lower()
    return seg(f"{bucket.upper()} {a.get('score', '')}".strip(), bucket)


def alert_what(a: dict) -> str:
    if a.get("class") == "trust":
        return "trust withdrawn: " + (", ".join(TRUST_REASONS.get(r, r) for r in a.get("trust_reason") or [])
                                      or "a trust check failed")
    path, _ = clause_parts(a)
    if is_low(a):
        return f"logged, not an alert: {path or title_of(a)}"
    return f"{title_of(a)}: {path}" if path else title_of(a)


def window(s: State, act: dict) -> list[dict]:
    """The alerts written while the act ran (between its start and done events)."""
    lo = int((act["start"] or {}).get("alerts_at") or 0)
    hi = (act["done"] or {}).get("alerts_at")
    hi = len(s.alerts) if hi is None else int(hi)
    return [a for a in s.alerts[lo:hi] if isinstance(a, dict)]


def ranked(alerts: list[dict]) -> list[dict]:
    """The alerts above Low, the most severe first (the first of equals first)."""
    shown = [a for a in alerts if not is_low(a)]
    return sorted(shown, key=lambda a: -(a.get("score") or 0) if isinstance(a.get("score"), (int, float)) else 0)


def step_result(s: State, act: dict) -> tuple[str, str]:
    """(style, text) under the act's caption: its result when done, what it waits for while it runs."""
    start, done = act["start"], act["done"]
    if not start:
        return "dim", ""
    failed = bool(done) and done.get("ok") is False
    if done and done.get("text"):
        return ("bad" if failed else "ok"), str(done["text"])
    name = act.get("act")
    if name == "envelope":
        env = s.envelope
        if env:
            return ("bad" if failed else "ok" if done else "run",
                    f"verified; envelope compiled in {compile_seconds(env):.1f} s with no training "
                    f"({len(env.get('files') or {}):,} files, {len(env.get('packages') or {}):,} packages)")
        if s.app and s.app.get("verified") is False:
            return "bad", f"NOT VERIFIED: {s.app.get('reason')}"
        return ("bad", "no envelope") if done else ("run", "checking the signature, the SBOM and the provenance…")
    alerts = window(s, act)
    shown = ranked(alerts)
    lows = len(alerts) - len(shown)
    if name == "trust":
        t = next((a for a in shown if a.get("class") == "trust"), None)
        if t:
            text = "trust withdrawn"
            if isinstance(t.get("latency_s"), (int, float)):
                text += f" in {t['latency_s']:.1f} s"
            text += ": " + (", ".join(TRUST_REASONS.get(r, r) for r in t.get("trust_reason") or []) or "a check failed")
            if str(t.get("runtime_state") or "").upper() == "CONFORMING":
                text += "; the pod still behaves as signed"
            return "ok", text
        return ("bad", "no trust alert") if done else ("run", "waiting for the trust loop (it checks every 2 s)…")
    if name == "log":
        return ("ok", "the log was checked") if done else ("run", "checking the hash chain…")
    if shown:
        top = shown[0]
        text = f"{len(shown)} alert{'s' if len(shown) != 1 else ''}, top: {alert_label(top)[0]} {alert_what(top)}"
    else:
        text = "no alert"
    if lows:
        text += f" · {lows} logged as Low, not alerts"
    if not done:
        return "run", text + " …"
    return ("bad" if failed else "ok"), text


def wrapped(text: str, width: int, lines: int) -> list[str]:
    """text in at most `lines` lines of `width` characters; the last one ends in an ellipsis if cut."""
    out = textwrap.wrap(text, max(width, 10), break_on_hyphens=False) or [""]
    if len(out) > lines:
        out = out[:lines]
        out[-1] = out[-1][:max(width - 1, 1)].rstrip() + "…"
    return out


def steps_part(s: State, width: int, two_lines: bool) -> list[list]:
    rows = [section("STEPS")]
    if not s.plan:
        return rows + [[seg(" no steps yet: they appear when make live-demo starts", "dim")]]
    indent = 16
    for act in s.acts:
        start, done = act["start"], act["done"]
        if done:
            icon = mark(done.get("ok") is not False)
        elif start:
            icon = seg("▶", "run")
        else:
            icon = seg("·", "dim")
        style = "now" if start and not done else "plain" if start else "dim"
        head = [seg(" "), icon, seg(f" {act.get('n')}  ", style), seg(f"{act.get('act', ''):<9} ", "label")]
        rstyle, result = step_result(s, act)
        if two_lines:
            caption = wrapped(act.get("caption") or "", width - indent, 2)
            rows.append(head + [seg(caption[0], style)])
            rows += [[seg(" " * indent), seg(more, style)] for more in caption[1:]]
            if result:
                for i, line in enumerate(wrapped(result, width - indent - 2, 2)):
                    rows.append([seg(" " * indent), seg("→ " if i == 0 else "  ", "dim"), seg(line, rstyle)])
        else:
            rows.append(head + ([seg(result, rstyle)] if result else [seg(act.get("caption") or "", style)]))
    return rows


def now_line(s: State) -> list:
    if not s.exists:
        return [seg(f" Waiting for the run folder {s.run}: make live-demo starts it", "dim")]
    if not s.plan:
        return [seg(" Starting: PROVBIND restarts on a fresh run folder…", "run")]
    total = len(s.acts)
    running = [a for a in s.acts if a["start"] and not a["done"]]
    failed = [a for a in s.acts if a["done"] and a["done"].get("ok") is False]
    if running:
        a = running[-1]
        t0 = seconds(a["start"].get("time"))
        took = f" · {int(max(s.now - t0, 0))} s" if t0 else ""
        return [seg(" ▶ ", "run"), seg(f"Step {a.get('n')} of {total}: {a.get('caption')}", "now"), seg(took, "dim")]
    done = [a for a in s.acts if a["done"]]
    if done and len(done) == total:
        t0, t1 = seconds(s.plan.get("time")), seconds(done[-1]["done"].get("time"))
        took = f" in {int(t1 - t0)} s" if t0 and t1 else ""
        if failed:
            return [seg(" ✗ ", "bad"), seg(f"{total} steps run{took}; step {failed[0].get('n')} failed", "now")]
        return [seg(" ✓ ", "ok"), seg(f"All {total} steps done{took}", "now")]
    nxt = next((a for a in s.acts if not a["start"]), None)
    if nxt:
        return [seg(" · ", "dim"), seg(f"Next, step {nxt.get('n')} of {total}: {nxt.get('caption')}", "now")]
    return [seg("")]


def featured(s: State) -> tuple[dict | None, str]:
    """The alert to show in full, and its section title: the most severe alert of the latest step
    that raised one; without steps, the newest alert above Low."""
    for act in reversed([a for a in s.acts if a["start"]]):
        shown = ranked(window(s, act))
        if shown:
            more = f" (the most severe of {len(shown)})" if len(shown) > 1 else ""
            return shown[0], f"ALERT · step {act.get('n')}, {act.get('act')}{more}"
    newest = next((a for a in reversed(s.alerts) if isinstance(a, dict) and not is_low(a)), None)
    return newest, "LATEST ALERT"


def alert_part(s: State, width: int, colour: bool, rows: int) -> list:
    a, title = featured(s)
    if not a:
        return [section("ALERT"), [seg(" no alert yet", "dim")]]
    return [section(title)] + [Raw(" " + line) for line in card(a, s.layers, colour, width - 1)[:rows]]


def log_part(s: State, rows: int) -> list:
    """The title, the chain's state, and the newest records that fit in rows lines."""
    chain = s.chain
    if not s.log or chain is None:
        return [section("LOG", "log/violations.jsonl · hash-chained · empty until the first alert")]
    title = section("LOG", f"{len(s.log)} records, each hashed with the one before it (#hash ← #previous)")
    if chain.ok:
        state = [seg("   "), mark(True), seg(f" the chain verifies: no record changed since it was logged", "ok")]
    else:
        state = [seg("   "), mark(False), seg(f" BROKEN at record k={chain.first_bad}: changed after it was logged "
                                            f"(stored hash ≠ hash now)", "bad")]
    entries = list(enumerate(s.log, 1))
    shown = entries[-rows:] if rows > 0 else []
    bad = chain.first_bad if not chain.ok else None
    if bad and rows >= 3 and all(i != bad for i, _ in shown):     # keep the broken record in view
        shown = [entries[bad - 1], (None, None)] + entries[-(rows - 2):]
    out = [title, state]
    for i, entry in shown:
        out.append([seg("   …", "dim")] if i is None else log_row(i, entry, i == bad))
    return out


def log_row(i: int, entry, broken: bool) -> list:
    if not isinstance(entry, dict):
        return [seg(f"  ✗ k={i:<3} ", "bad"), seg("not a JSON record", "bad")]
    a = entry.get("record") if isinstance(entry.get("record"), dict) else {}
    stored, prev = str(entry.get("hash") or ""), str(entry.get("prev") or "")
    label = alert_label(a)
    if broken:
        try:
            now = chain_hash(prev if len(prev) == 64 else ZERO, a)
        except (TypeError, ValueError):
            now = "?" * 8
        hashes = seg(f"#{stored[:8]} ≠ #{now[:8]}", "bad")
    else:
        hashes = seg(f"#{stored[:8]} ← #{prev[:8]}", "dim")
    return [seg("  ✗ " if broken else "    ", "bad"), seg(f"k={entry.get('k', i):<3} ", "bad" if broken else "dim"),
            seg(f"{clock(a.get('time'))}  ", "dim"), hashes, seg("  "),
            seg(f"{label[0]:<12}", label[1] if not is_low(a) else "low"),
            seg(alert_what(a), "bad" if broken else "plain")]


def clock(value) -> str:
    t = seconds(value)
    return datetime.fromtimestamp(t).strftime("%H:%M:%S") if t else "--:--:--"


# --- the data we used and the services' activity (two columns only) -------------------------------------
def data_part(s: State, width: int) -> list[list]:
    """THE DATA WE USED in three lines, from the files eval/demo_data.py reads; empty without them. ML-B's
    windows are those of the image on the board, under the run's policy set, when the folder is there."""
    d = summary()
    rows = [section("THE DATA WE USED", "from files in the repository · make live-demo-data shows them in full")]

    def row(label, *parts, short=None):
        line = [seg(f" {label:<13}", "label"), *parts]
        rows.append(line if short is None or visible(line) <= width else [seg(f" {label:<13}", "label"), *short])
    if d.get("runs"):
        per = f" × {d['per_scenario']} runs" if d.get("per_scenario") else ""
        head = f"{d['scenarios']} scenarios{per} = {d['runs']} runs (D4): "
        row("Tested on", seg(head + f"{d['attack_runs']} runtime attacks, {d['trust_runs']} trust problems, "
                                    f"{d['benign_runs']} benign"),
            short=[seg(head + f"{d['attack_runs']} attack, {d['trust_runs']} trust, {d['benign_runs']} benign")])
        row("Result", seg(f"caught {d['caught']} of {d['bad_runs']}", "ok" if d["caught"] else "bad"),
            seg(" attack and trust runs · "),
            seg(f"flagged {d['flagged']} of {d['benign_runs']}", "ok" if not d["flagged"] else "bad"),
            seg(f" benign · F1 {d['f1']:.2f}"))
    sets = window_sets()
    mine = matching_set(sets, (s.app or {}).get("image_digest"), str(s.settings.get("POLICY_SET") or "opt"))
    if mine:
        mlb = [f"ML-B: {mine['total']} windows of this image, {mine['features']} features (D2)"]
    elif len(sets) > 1:
        mlb = [f"ML-B: {sum(w['total'] for w in sets)} windows in {len(sets)} folders (D2)"]
    else:
        mlb = [f"ML-B: {w['total']} windows, {w['features']} features (D2)" for w in sets]
    ml = ([f"ML-A: {d['images']} images, {d['image_features']} features (D1)"] if d.get("images") else []) + mlb
    if ml:
        row("ML data", seg(" · ".join(ml)))
    return rows if len(rows) > 1 else []


def activity_part(s: State, rows: int) -> list:
    """ACTIVITY: the newest lines of PROVBIND's services, and Falco's alerts for the app, one line each."""
    out = [section("ACTIVITY", "what PROVBIND's services write (logs/), and Falco's alerts for the app")]
    lines = [e for e in s.activity or [] if e[1] in ACTIVITY]
    if not lines:
        return out + [[seg(" nothing yet: the services start with make live-demo", "dim")]]
    for when, source, style, text in lines[-max(rows, 1):]:
        out.append([seg(f" {when}  ", "dim"), seg(f"{source:<8}", source if source in COLOURS else "dim"),
                    seg(text, "bad" if style == "bad" else "trust" if source == "trust" else "plain")])
    return out


# --- the whole board -------------------------------------------------------------------------------------
def header(s: State, width: int) -> list:
    if not s.exists:
        status = seg("waiting", "dim")
    elif s.live:
        status = seg("LIVE", "ok")
    elif s.services:
        status = seg("services stopped: an earlier run", "run")
    else:
        status = seg("a recorded run", "run")
    right = [seg(f"{s.run.name} · "), status, seg(f" · {datetime.fromtimestamp(s.now).strftime('%H:%M:%S')}")]
    left = [seg(" PROVBIND · live demo", "head"), seg("  what we have · steps · log", "dim")]
    gap = width - visible(left) - visible(right)
    return left + [seg(" " * gap)] + right if gap > 1 else fit(left + [seg("  ")] + right, width)


def show(item, width: int, colour: bool) -> str:
    """One line of the board, at most width visible characters."""
    if isinstance(item, Raw):
        return item if colour else strip(item)
    return paint(fit(item, width), colour)


def show_padded(item, width: int, colour: bool) -> str:
    if isinstance(item, Raw):
        text = item if colour else strip(item)
        return text + " " * max(width - len(strip(text)), 0)
    return paint(pad(item, width), colour)


def render(s: State, width: int = 100, height: int = 40, colour: bool = False) -> list[str]:
    """The board as lines of at most width visible characters, no more than height of them."""
    width, height = max(width, 60), max(height, 12)
    top = [header(s, width), now_line(s), [seg("─" * width, "dim")]]
    blank: list = [seg("")]
    if width >= WIDE:
        left_w = (width - 3) * 52 // 100
        right_w = width - 3 - left_w
        data = data_part(s, left_w)
        have = (data + [blank] if data else []) + what_we_have(s, left_w)
        left = have + [blank] + steps_part(s, left_w, True)
        if len(top) + len(left) > height:                        # a short terminal: one line per step
            left = have + [blank] + steps_part(s, left_w, False)
        if len(top) + len(left) > height:                        # shorter still: without the data
            left = what_we_have(s, left_w) + [blank] + steps_part(s, left_w, False)
        alert = alert_part(s, right_w, colour, 6)
        room = height - len(top) - len(alert) - 1                # rows for the log, and the activity under it
        if s.activity is not None and room >= 14:
            log = log_part(s, min(max(len(s.log), 3), room - 9))   # leaves the activity 5 lines or more
            right = alert + [blank] + log + [blank] + activity_part(s, room - len(log) - 2)
        else:
            right = alert + [blank] + log_part(s, max(room - 2, 3))
        lines = [show(item, width, colour) for item in top]
        bar = paint([seg("│", "dim")], colour)
        for i in range(max(len(left), len(right))):
            l_part = show_padded(left[i], left_w, colour) if i < len(left) else " " * left_w
            r_part = show(right[i], right_w, colour) if i < len(right) else ""
            lines.append(f"{l_part} {bar} {r_part}".rstrip())
        return clip(lines, width, height)
    have = what_we_have(s, width)
    for two_lines, with_alert in ((True, True), (False, True), (False, False)):
        steps = steps_part(s, width, two_lines)
        alert = alert_part(s, width, colour, 4) if with_alert else []
        fixed = len(top) + len(have) + 1 + len(steps) + 1 + (len(alert) + 1 if with_alert else 0) + 2
        if height - fixed >= 3:
            break
    items = top + have + [blank] + steps + [blank] + (alert + [blank] if with_alert else [])
    items += log_part(s, max(height - fixed, 3))
    return clip([show(item, width, colour) for item in items], width, height)


def clip(lines: list[str], width: int, height: int) -> list[str]:
    """No line wider than the terminal (it would wrap) and no more lines than it has rows (it would scroll)."""
    out = []
    for line in lines[:height]:
        if len(strip(line)) > width:
            line = strip(line)[:width - 1] + "…"
        out.append(line)
    return out


def alive(pid: int, proc: Path = Path("/proc")) -> bool:
    """Is process pid still running? One that ended but that its parent has not reaped yet is not."""
    try:
        stat = (proc / str(pid) / "stat").read_text()
    except OSError:
        if proc.is_dir():
            return False
        try:                                                # no /proc: ask the kernel
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True
    return stat.rpartition(")")[2].split()[:1] not in (["Z"], ["X"])


def follow(run: Path, colour: bool, interval: float = 0.5, pod_prefix: str | None = None,
           until_pid: int | None = None, hold: float = 2.0, out=None) -> bool:
    """Redraw the board until Ctrl+C or, with until_pid, until hold seconds after that process ended.
    True when it stopped because the process ended: the last frame then stays on the screen, and the
    cursor stays hidden for the caller to show again (scripts/live-demo-video.sh, after the recording)."""
    from eval.demo_log import Log                       # here: eval.demo_log imports this module
    out = out or sys.stdout
    files, inode, previous, feed, gone, ended = None, None, None, None, None, False
    activity: deque = deque(maxlen=200)
    if colour:
        out.write("\033[?25l\033[2J")                       # hide the cursor, clear the screen
    try:
        while True:
            last = gone is not None and time.monotonic() - gone >= hold
            try:
                ino = os.stat(run).st_ino
            except OSError:
                ino = None
            if files is None or ino != inode:               # a new run folder: forget the old one's files
                files, inode, feed = Files(run), ino, None
                activity.clear()
            width, height = shutil.get_terminal_size((100, 40))
            state = State(run, files, pod_prefix=pod_prefix)
            if state.exists:
                if feed is None:
                    feed = Log(run, str(state.settings.get("NAMESPACE") or "demo"), state.prefix)
                activity.extend(e for e in feed.poll() if e[1] in ACTIVITY)
            state.activity = list(activity)
            frame = render(state, width, height, colour)
            if frame != previous:
                if colour:
                    out.write("\033[H" + "\n".join(f"{line}\033[K" for line in frame) + "\033[J")
                else:
                    out.write("\n".join(frame) + "\n\n")
                out.flush()
                previous = frame
            if last:
                ended = True
                return True
            if until_pid is not None and gone is None and not alive(until_pid):
                gone = time.monotonic()
            time.sleep(interval)
    finally:
        if colour and not ended:
            out.write("\033[?25h\n")
            out.flush()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.demo_board", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", default=os.environ.get("PROVBIND_RUN", "./run-demo"),
                    help="run folder to show (default $PROVBIND_RUN or ./run-demo)")
    ap.add_argument("--follow", action="store_true", help="redraw twice a second (the live board)")
    ap.add_argument("--until-pid", type=int, metavar="PID",
                    help="with --follow: stop HOLD seconds after process PID ends, leaving the last frame on the "
                         "screen and the cursor hidden (scripts/live-demo-video.sh shows it again)")
    ap.add_argument("--hold", type=float, default=2.0, metavar="HOLD",
                    help="seconds to keep following after PID ends (default 2)")
    ap.add_argument("--pod-prefix", help="the app's pods (default: the run's DEPLOY setting, else demo-app)")
    ap.add_argument("--width", type=int, help="columns (default: the terminal's)")
    ap.add_argument("--height", type=int, help="rows (default: the terminal's)")
    ap.add_argument("--no-color", action="store_true", help="plain text")
    args = ap.parse_args(argv)
    colour = sys.stdout.isatty() and not args.no_color
    run = Path(args.run)
    if args.follow:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))    # stop as on Ctrl+C: the cursor comes back
        follow(run, colour, pod_prefix=args.pod_prefix, until_pid=args.until_pid, hold=args.hold)
        return 0
    size = shutil.get_terminal_size((100, 40))
    state = State(run, Files(run), pod_prefix=args.pod_prefix)
    if state.exists:
        from eval.demo_log import Log
        state.activity = [e for e in Log(run, str(state.settings.get("NAMESPACE") or "demo"), state.prefix).poll()
                          if e[1] in ACTIVITY]
    for line in render(state, args.width or size.columns, args.height or size.lines, colour):
        print(line)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
