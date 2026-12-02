"""Helpers for scripts/live-demo.sh: counts and short summaries read from the run folder.

    python -m eval.live_demo count    --run R [--cls D_exec] [--sub undeclared] [--low | --alerts]
    python -m eval.live_demo envelope --run R [--pod-prefix demo-app]          # envelope act
    python -m eval.live_demo since    --run R --since N   # the alerts after the first N (attack act)
    python -m eval.live_demo incident --run R                                  # attack-1's two alerts
    python -m eval.live_demo trust    --run R                                  # trust act
    python -m eval.live_demo binding  --run R --pod-prefix demo-app-unsigned   # unsigned act
    python -m eval.live_demo falco    --run R --since N [--namespace demo --pod-prefix demo-app]
                                      # Falco's alerts after line N of falco.jsonl, for that app only
    python -m eval.live_demo lines    --file F            # number of lines, 0 when F does not exist
    python -m eval.live_demo advisory --run R --id MAL-2026-9001 --ecosystem PyPI --package requestz-helper \
                                      [--pkg-version 0.1.0]  # write the trust act's advisory; prints its path
    python -m eval.live_demo step     --run R --event plan --item envelope=CAPTION ... [--setting K=V ...]
    python -m eval.live_demo step     --run R --event start|done --n 2 --act shell [--text T] [--ok 1|0]
                                      # the demo's steps, for the audience board (eval/demo_board.py)

Prints plain text for the presenter's terminal (docs/LIVE-DEMO.md). Every command but `advisory` and
`step` only reads. A summary whose data is not there yet prints one line saying so; every command exits
0, so the demo goes on.

`step` appends one event to <run>/logs/demo-steps.jsonl, the demo script's own log of its steps (the
run folder's logs/ holds the demo's service logs too; no PROVBIND part reads it). plan lists the acts
with their captions; start and done mark one act. Each event records alerts_at, the number of complete
lines in alerts.jsonl at that moment, so the board can count each act's alerts without comparing clocks.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from eval.demo_view import clause_parts, title_of

CHECK_NAMES = {"v_sig": "signature", "v_M": "manifest", "v_C": "config", "v_B": "SBOM", "v_P": "provenance",
               "v_trans": "transparency log", "v_trust": "signer trusted"}
TRUST_REASONS = {"key": "signing key revoked", "comp": "component advisory",
                 "builder": "builder denied", "trans": "transparency record broken"}


def load_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def load_jsonl(path: Path) -> list[dict]:
    out = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def alerts(run: Path) -> list[dict]:
    return load_jsonl(Path(run) / "alerts.jsonl")


def is_low(a: dict) -> bool:
    return a.get("class") != "trust" and str(a.get("bucket") or "low").lower() == "low"


def count(run: Path, cls: str | None = None, sub: str | None = None, which: str = "any") -> int:
    """Alerts of a class (and subclass); which = "any", "alerts" (above Low) or "low"."""
    n = 0
    for a in alerts(run):
        if cls and a.get("class") != cls or sub and a.get("subclass") != sub:
            continue
        if which == "alerts" and is_low(a) or which == "low" and not is_low(a):
            continue
        n += 1
    return n


def newest(run: Path, cls: str, sub: str | None = None) -> dict | None:
    found = [a for a in alerts(run) if a.get("class") == cls and (sub is None or a.get("subclass") == sub)]
    return found[-1] if found else None


def binding_for(run: Path, prefix: str, ready: bool | None = None) -> dict | None:
    doc = load_json(Path(run) / "bindings.json", {})
    for b in (doc.values() if isinstance(doc, dict) else []):
        if not isinstance(b, dict) or not str(b.get("pod", "")).startswith(prefix):
            continue
        if prefix == "demo-app" and str(b.get("pod", "")).startswith("demo-app-unsigned"):
            continue
        if ready is None or bool(b.get("envelope_ready")) == ready:
            return b
    return None


def hex_of(digest) -> str:
    return str(digest or "").split(":", 1)[-1]


def checks_line(checks: dict) -> str:
    marks = [f"{CHECK_NAMES.get(k, k)} {'ok' if v else 'FAILED'}" for k, v in checks.items() if v is not None]
    return ", ".join(marks) or "no checks recorded"


def envelope_summary(run: Path, prefix: str = "demo-app") -> list[str]:
    b = binding_for(run, prefix, ready=True) or binding_for(run, prefix)
    if not b:
        return [f"no binding yet for a pod named {prefix}*"]
    digest = b.get("image_digest")
    ctx = load_json(Path(run) / "contexts" / f"{hex_of(digest)}.json", {}) or {}
    env = load_json(Path(run) / "envelopes" / f"{hex_of(digest)}.json", {}) or {}
    verify_s = (ctx.get("verify_ms") or 0) / 1000
    lines = [f"admission: {checks_line(ctx.get('checks') or {})}"
             + (f" (verified in {verify_s:.1f} s)" if verify_s else "")]
    if not env:
        lines.append("no envelope yet" if b.get("verified") else f"not verified: {b.get('reason')}")
        return lines
    compile_s = sum(v for v in (env.get("timings_ms") or {}).values() if isinstance(v, (int, float))) / 1000
    image = env.get("image") or {}
    lines.append(f"envelope compiled in {compile_s:.1f} s, from the signed evidence alone "
                 f"(no training, no observation period):")
    lines.append(f"  {len(env.get('layers') or [])} layers · {len(env.get('files') or {}):,} files · "
                 f"{len(env.get('packages') or {}):,} packages · {len(env.get('closure') or [])} programs and "
                 f"libraries in the execution closure")
    who = [f"built by {image['builder_id']}" if image.get("builder_id") else "",
           f"commit {str(image['source_commit'])[:8]}" if image.get("source_commit") else "",
           f"Rekor entry {image['rekor_log_index']}" if image.get("rekor_log_index") is not None else ""]
    who = [w for w in who if w]
    if who:
        lines.append("  " + " · ".join(who))
    return lines


def where_from(a: dict) -> str:
    attr = a.get("attribution") or {}
    bits = []
    if attr.get("layer"):
        bits.append(f"layer {hex_of(attr['layer'])[:12]}")
    if attr.get("package"):
        bits.append(f"package {attr['package']}")
    if attr.get("depth") is not None:
        bits.append(f"depth {attr['depth']}")
    return ", ".join(bits) or "no layer or package: not part of the signed image"


def incident_summary(run: Path) -> list[str]:
    ex, wr = newest(run, "D_exec", "undeclared"), newest(run, "D_write")
    if not ex and not wr:
        return ["no attack alert yet"]
    lines = []
    for a in (ex, wr):
        if a:
            lines.append(f"{str(a.get('bucket', '')).upper()} {a.get('score')}: {a.get('class')}/{a.get('subclass')}"
                         f" -> {where_from(a)}")
    if ex and wr:
        same = ex.get("chain_id") and ex.get("chain_id") == wr.get("chain_id")
        lines.append(f"one incident ({ex.get('chain_id')})" if same else
                     f"two incidents ({ex.get('chain_id')}, {wr.get('chain_id')})")
    return lines


def since_summary(run: Path, since: int = 0) -> list[str]:
    """One line per alert above Low after the first `since` alerts, then how many Low records came."""
    new = alerts(run)[since:]
    shown = [a for a in new if not is_low(a)]
    lines, prev_chain = [], None
    for a in shown:
        if a.get("class") == "trust":
            label = "TRUST"
            what = "Trust withdrawn: " + (", ".join(TRUST_REASONS.get(r, r) for r in a.get("trust_reason") or [])
                                          or "trust check failed")
        else:
            label = f"{str(a.get('bucket') or '').upper()} {a.get('score')}"
            path, _ = clause_parts(a)
            what = f"{title_of(a)}: {path}" if path else title_of(a)
        chain = a.get("chain_id")
        same = bool(chain) and chain == prev_chain
        prev_chain = chain
        lines.append(f"{label}  {what} -> {where_from(a)}" + ("  (same incident)" if same else ""))
    if not shown:
        lines.append("no alert")
    lows = len(new) - len(shown)
    if lows:
        lines.append(f"(and {lows} Low record{'s' if lows != 1 else ''}: logged, not alerts)")
    return lines


def trust_summary(run: Path) -> list[str]:
    a = newest(run, "trust")
    if not a:
        return ["no trust alert yet"]
    why = a.get("trust_reason") or []
    reasons = ", ".join(TRUST_REASONS.get(r, r) for r in why) or "trust check failed"
    attr = a.get("attribution") or {}
    lines = [f"trust withdrawn: {reasons}" + (f"; {where_from(a)}" if attr.get("package") or attr.get("layer") else "")]
    if isinstance(a.get("latency_s"), (int, float)):
        lines.append(f"raised {a['latency_s']:.1f} s after {'the advisory appeared' if 'comp' in why else 'the change'}")
    state = str(a.get("runtime_state") or "").upper()
    if state == "CONFORMING":
        lines.append("the pod still behaves as signed (CONFORMING): only its trust changed")
    elif state:
        lines.append(f"runtime state of the pod: {state} (from an earlier alert, not from this change)")
    return lines


def binding_summary(run: Path, prefix: str) -> list[str]:
    b = binding_for(run, prefix)
    if not b:
        return [f"no binding yet for a pod named {prefix}*"]
    ctx = load_json(Path(run) / "contexts" / f"{hex_of(b.get('image_digest'))}.json", {}) or {}
    verdict = "VERIFIED" if b.get("verified") else "NOT VERIFIED"
    lines = [f"{b.get('pod')}: {verdict}: {b.get('reason') or 'no reason recorded'}"]
    if ctx.get("checks"):
        lines.append(f"admission checks: {checks_line(ctx['checks'])}")
    lines.append("envelope: none (nothing to verify its behaviour against)" if not b.get("envelope_ready")
                 else "envelope: ready")
    return lines


def falco_pod(event: dict) -> tuple[str, str]:
    """(namespace, pod) of a Falco alert, as eval/compare.py reads them; empty for the host."""
    f = event.get("output_fields") or {}
    return str(f.get("k8s.ns.name") or ""), str(f.get("k8s.pod.name") or "")


def falco_summary(run: Path, since: int = 0, limit: int = 3, namespace: str | None = None,
                  pod_prefix: str = "") -> list[str]:
    """Falco's alerts after line `since` of falco.jsonl. With a namespace, only that app's: Falco watches
    the whole machine, so the VM's own desktop programs raise alerts too."""
    events = load_jsonl(Path(run) / "falco.jsonl")[since:]
    if namespace is not None:
        events = [e for e in events if falco_pod(e)[0] == namespace and falco_pod(e)[1].startswith(pod_prefix)]
    if not events:
        return ["Falco: no alert"]
    rules: dict[str, str] = {}
    for e in events:
        rules.setdefault(str(e.get("rule") or "?"), str(e.get("priority") or "?"))
    lines = [f"Falco: {rule} ({priority})" for rule, priority in list(rules.items())[:limit]]
    if len(rules) > limit:
        lines.append(f"Falco: and {len(rules) - limit} more rules")
    lines.append(f"Falco: {len(events)} alert{'s' if len(events) != 1 else ''} in all")
    return lines


def write_advisory(run: Path, aid: str, ecosystem: str, package: str, version: str | None = None) -> Path:
    """An OSV advisory for one package in the trust loop's local feed, run/advisories/<package>.json,
    written to a temporary name first so the loop never reads half a file. No version: every version.
    A MAL- id withdraws trust; any other id is only reported (alerts/trust.py)."""
    affected: dict = {"package": {"ecosystem": ecosystem, "name": package}}
    if version:
        affected["versions"] = [version]
    malicious = aid.upper().startswith("MAL-")
    doc = {"id": aid,
           "summary": f"{package} is malicious (PROVBIND live-demo advisory)" if malicious
           else f"{package} has a vulnerability (PROVBIND live-demo advisory)",
           "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "affected": [affected],
           "database_specific": {"provbind_test": True}}
    path = Path(run) / "advisories" / (re.sub(r"[^A-Za-z0-9._-]+", "_", package).strip("._") + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")          # not *.json, so the loop's glob skips it
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def lines_in(path: Path) -> int:
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


STEPS_FILE = Path("logs") / "demo-steps.jsonl"


def complete_lines(path: Path) -> int:
    """The number of newline-terminated lines: a line still being written is not counted."""
    try:
        with open(path, "rb") as f:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 16), b""))
    except OSError:
        return 0


def pairs(items) -> list[tuple[str, str]]:
    """["envelope=caption text", ...] -> [("envelope", "caption text"), ...]; an item without "=" has no text."""
    out = []
    for item in items or []:
        key, _, value = str(item).partition("=")
        if key:
            out.append((key, value))
    return out


def write_step(run: Path, event: str, n: int | None = None, act: str | None = None, text: str | None = None,
               ok: bool | None = None, items=None, settings=None) -> dict:
    """Append one step event to <run>/logs/demo-steps.jsonl (append-only, one JSON object per line)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    entry: dict = {"time": now, "event": event}
    if event == "plan":
        entry["acts"] = [{"n": i, "act": name, "caption": caption} for i, (name, caption) in enumerate(pairs(items), 1)]
        entry["settings"] = dict(pairs(settings))
    if n is not None:
        entry["n"] = n
    if act:
        entry["act"] = act
    if text:
        entry["text"] = text
    if ok is not None:
        entry["ok"] = bool(ok)
    entry["alerts_at"] = complete_lines(Path(run) / "alerts.jsonl")
    path = Path(run) / STEPS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.live_demo", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("count", "envelope", "since", "incident", "trust", "binding", "falco", "lines",
                                     "advisory", "step"))
    ap.add_argument("--run", default=os.environ.get("PROVBIND_RUN", "./run"))
    ap.add_argument("--cls")
    ap.add_argument("--sub")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--low", action="store_true", help="count: Low records only")
    group.add_argument("--alerts", action="store_true", help="count: alerts above Low only")
    ap.add_argument("--pod-prefix", default="demo-app")
    ap.add_argument("--namespace", help="falco: only alerts from pods in this namespace (with --pod-prefix)")
    ap.add_argument("--since", type=int, default=0, help="since: alerts already shown; falco: lines already shown")
    ap.add_argument("--file")
    ap.add_argument("--id", help="advisory: its id (MAL-... withdraws trust)")
    ap.add_argument("--ecosystem", default="PyPI", help="advisory: the OSV ecosystem (default PyPI)")
    ap.add_argument("--package", help="advisory: the package name")
    ap.add_argument("--pkg-version", default="", help="advisory: the affected version (default: every version)")
    ap.add_argument("--event", choices=("plan", "start", "done"), help="step: what happened")
    ap.add_argument("--n", type=int, help="step: the act's number in the plan")
    ap.add_argument("--act", help="step: the act's name")
    ap.add_argument("--text", help="step: the caption (start) or the result (done)")
    ap.add_argument("--ok", type=int, choices=(0, 1), help="step done: 1 the act finished, 0 it failed")
    ap.add_argument("--item", action="append", help="step plan: NAME=CAPTION, once per act, in order")
    ap.add_argument("--setting", action="append", help="step plan: KEY=VALUE, a setting the board shows")
    args = ap.parse_args(argv)
    run = Path(args.run)
    if args.what == "step":
        if not args.event:
            ap.error("step needs --event")
        write_step(run, args.event, args.n, args.act, args.text, None if args.ok is None else bool(args.ok),
                   args.item, args.setting)
    elif args.what == "count":
        print(count(run, args.cls, args.sub, "low" if args.low else "alerts" if args.alerts else "any"))
    elif args.what == "lines":
        print(lines_in(Path(args.file or run / "falco.jsonl")))
    elif args.what == "advisory":
        if not args.id or not args.package:
            ap.error("advisory needs --id and --package")
        print(write_advisory(run, args.id, args.ecosystem, args.package, args.pkg_version or None))
    else:
        out = {"envelope": lambda: envelope_summary(run, args.pod_prefix),
               "since": lambda: since_summary(run, args.since),
               "incident": lambda: incident_summary(run),
               "trust": lambda: trust_summary(run),
               "binding": lambda: binding_summary(run, args.pod_prefix),
               "falco": lambda: falco_summary(run, args.since, namespace=args.namespace,
                                              pod_prefix=args.pod_prefix)}[args.what]()
        for line in out:
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
