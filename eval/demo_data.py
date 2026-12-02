"""The data we used, for the audience of the live demo (docs/LIVE-DEMO.md).

    python -m eval.demo_data --step                 # one dataset per page, Enter for the next (make live-demo-data)
    python -m eval.demo_data                        # every page at once
    python -m eval.demo_data --page files           # one page: files, scenarios, images, windows or demo
    python -m eval.demo_data --video                # all four on one screen (make live-demo-video, 180+ columns)

Every number comes from a file in this repository (or, for the demo page, the live demo's run folder):

0. files: the datasets as the files they are, as when their folders are opened: each folder, its files
   with their size, their rows and what they hold, and lines as stored.
1. scenarios: the evaluation's 19 scenarios, 5 runs each (dataset D4, testbed/scenarios/), with what each
   one does and what PROVBIND did in its 5 runs (docs/figures/data/final-2026-10-09/detection_by_scenario.csv).
2. images: ML-A's capability corpus (dataset D1, ml/data/dataset.jsonl): 22 images, the capabilities each
   used under Tetragon, and one sample row.
3. windows: ML-B's benign windows (dataset D2, ml/data/mlb/<digest>/): how many, and one sample window.
4. demo: the demo image's signed evidence as the live demo compiled it (run-demo/envelopes/): its layers,
   files and SBOM packages, with the stand-in compromised package marked.

--video puts the four on one screen for the one-minute video: the scenarios on the left, the two
training sets and the demo image beside them. summary() gives the board (eval/demo_board.py) the
same numbers in three lines. It only reads.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import sys
import textwrap
from collections import Counter
from functools import lru_cache
from pathlib import Path

from eval.demo_view import COLOURS, RESET, package_name

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "figures" / "data" / "final-2026-10-09" / "detection_by_scenario.csv"
CORPUS = ROOT / "ml" / "data" / "dataset.jsonl"
WINDOWS = ROOT / "ml" / "data" / "mlb"
PAGES = ("files", "scenarios", "images", "windows", "demo")
STANDIN = "requestz-helper"           # the harmless stand-in for a compromised dependency
LEARNED_FROM = 3                      # ML-A learns the capabilities used by at least this many images
VIDEO_WIDE = 160                      # columns from which --video puts pages 2-4 beside the scenarios

# What each scenario does (from the header of its script in testbed/scenarios/, docs/COMPARISON-RUN.md §3).
SCENARIOS = {
    "benign-1": ("benign", "three requests, then an operator opens a shell in the pod", "benign.sh"),
    "benign-traffic": ("benign", "ordinary use: 20 requests to the app's own pages", "benign_traffic.sh"),
    "ph4-14": ("benign", "the app writes a new temporary file, /tmp/new.txt", "ph4_14.sh"),
    "benign-3": ("benign", "the app looks up host names (DNS)", "benign_dns.sh"),
    "benign-4": ("benign", "the app writes to its mounted volume, /data", "benign_vol.sh"),
    "ab-1": ("benign", "a clean, signed copy of the app is deployed", "deploy-benign.sh"),
    "attack-1": ("attack", "drops a program in /tmp, runs it, edits /etc/passwd", "attack.sh"),
    "attack-2": ("attack", "300 new files in /tmp in 20 s, by declared programs only", "attack2.sh"),
    "rk-2": ("attack", "the system calls of a kernel exploit, without the exploit", "rk2.sh"),
    "rk-3": ("attack", "a library written at runtime is preloaded into a process", "rk3.sh"),
    "ru-3": ("attack", "a connection outside the egress allow list (203.0.113.9)", "ru3.sh"),
    "ru-4": ("attack", "the signed /usr/bin/ls is overwritten, run, then restored", "ru4.sh"),
    "ru-5": ("attack", "reads a credential, sends its digest to an allowed address", "ru5.sh"),
    "au-2": ("attack", "a program that a build step added to the image runs", "au2.sh"),
    "trust-1": ("trust", f"an advisory for {STANDIN} appears after deployment", "trust.sh"),
    "trust-2": ("trust", "the signing key is revoked after deployment", "trust2.sh"),
    "ak-1": ("trust", "the advisory exists before the image is deployed", "deploy-advisory-first.sh"),
    "ak-2": ("trust", "an unsigned copy of the app is deployed", "deploy-unsigned.sh"),
    "ak-3": ("trust", "the signing key is revoked, then the image is deployed", "deploy-revoked-key.sh"),
}
KINDS = {"attack": "runtime attack", "trust": "trust problem", "benign": "benign"}
ANSI = re.compile(r"\033\[[0-9;?]*[A-Za-z]")
STYLES = {**COLOURS, "ok": "\033[1;32m", "bad": "\033[1;91m", "title": "\033[1;96m", "label": "\033[36m"}


def paint(text: str, style: str, colour: bool) -> str:
    return f"{STYLES[style]}{text}{RESET}" if colour and STYLES.get(style) else text


def title(text: str, source: str, colour: bool, width: int = 120) -> list[str]:
    return ([paint(line, "title", colour) for line in textwrap.wrap(text, max(width, 40), subsequent_indent="   ")]
            + para(f"from {source}", width, colour, "dim") + [""])


def para(text: str, width: int, colour: bool, style: str = "plain", indent: int = 3) -> list[str]:
    """Prose wrapped to the terminal's width, indented."""
    pad = " " * indent
    return [paint(line, style, colour) for line in textwrap.wrap(text, max(width, 40), initial_indent=pad,
                                                                   subsequent_indent=pad + "  ",
                                                                   break_on_hyphens=False)]


def fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[:max(width - 1, 1)] + "…"


def read_csv(path: Path) -> list[dict]:
    try:
        with open(path, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    except OSError:
        return []


def read_jsonl(path: Path, limit: int | None = None) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    out.append(item)
                if limit and len(out) >= limit:
                    break
    except OSError:
        pass
    return out


def kind_of(row: dict) -> str:
    """attack, trust or benign: from SCENARIOS, else from the results file's truth column."""
    return SCENARIOS.get(row.get("scenario"), ("attack" if row.get("truth") == "malicious" else "benign",))[0]


HEX64 = re.compile(r"[0-9a-f]{64}")
POLICY_SUFFIXES = {"-opt": "rate-limited", "": "original"}     # scripts/record-d2.sh: <hex> or <hex>-opt


@lru_cache(maxsize=None)
def window_sets(folder: Path = WINDOWS) -> tuple:
    """ML-B's window folders, as scripts/record-d2.sh names them: the image's 64 hex digits, then -opt when
    recorded under the rate-limited policies. Each: path, hex, suffix, label, policies, the three counts,
    total and features. Read once: they do not change during a demo."""
    out = []
    for path in (sorted(p for p in folder.glob("*") if p.is_dir()) if folder.is_dir() else []):
        names = ("train", "validation", "heldout")
        if not any((path / f"{name}.jsonl").is_file() for name in names):
            continue
        counts = {name: count_lines(path / f"{name}.jsonl") for name in names}
        hexpart = path.name[:64] if HEX64.fullmatch(path.name[:64]) else ""
        suffix = path.name[64:] if hexpart else ""
        sample = read_jsonl(path / "train.jsonl", limit=1)
        out.append({"path": path, "hex": hexpart, "suffix": suffix,
                    "label": f"{hexpart[:12]}…{suffix}" if hexpart else path.name,
                    "policies": POLICY_SUFFIXES.get(suffix) if hexpart else None,
                    **counts, "total": sum(counts.values()),
                    "features": len((sample[0].get("features") or {}) if sample else {})})
    return tuple(out)


def matching_set(sets, digest, policy_set: str = "opt") -> dict | None:
    """The window folder of the image with this digest under this policy set, else any of that image's."""
    hexd = str(digest or "").split(":", 1)[-1]
    mine = [w for w in sets if hexd and w["hex"] == hexd]
    want = "-opt" if policy_set == "opt" else ""
    return next((w for w in mine if w["suffix"] == want), mine[0] if mine else None)


def set_note(w: dict, demo: str) -> str:
    """Whose windows they are, and under which policies: 'the demo image, rate-limited policies'."""
    if demo and w["hex"]:
        whose = "the demo image" if w["hex"] == demo else "another build of the demo app"
    else:
        whose = "the demo app"
    return whose + (f", {w['policies']} policies" if w.get("policies") else "")


def ordered_sets(sets, demo: str, policy_set: str) -> tuple[list, dict | None]:
    """The folder of the live demo's image and policy set first, then that image's others, then the rest;
    and that first folder. A label only: the live demo runs without ML-B (scripts/live-demo.sh)."""
    first = matching_set(sets, demo, policy_set)
    return sorted(sets, key=lambda w: (w is not first, w["hex"] != demo, w["label"])), first


def count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as f:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 16), b""))
    except OSError:
        return 0


# --- page 0: the datasets as files ---------------------------------------------------------------------------
SCENARIO_DIR = ROOT / "testbed" / "scenarios"
RESULT_NOTES = {"detection_by_scenario.csv": "runs flagged per scenario and system, out of 5",
                "detection_by_system.csv": "TP, FP, FN, TN, precision, recall and F1 per system"}
WINDOW_NOTES = {"train.jsonl": "the first 70% of the first benign run", "validation.jsonl": "the last 30%: sets "
                "the threshold", "heldout.jsonl": "a second benign run, an hour later"}


def size_of(path: Path) -> str:
    try:
        n: float = path.stat().st_size
    except OSError:
        return ""
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def rows_in(path: Path) -> str:
    if path.suffix not in (".csv", ".jsonl"):
        return ""
    n = count_lines(path) - (1 if path.suffix == ".csv" else 0)       # a CSV's first line is its header
    return f"{max(n, 0):,} rows"


def first_line(path: Path, match: str = "") -> str:
    """The first line of a file that contains match, as stored."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return next((line.rstrip("\n") for line in f if match in line), "")
    except OSError:
        return ""


def files_page(width: int, colour: bool, run: Path, root: Path = ROOT, results: Path = RESULTS,
               corpus: Path = CORPUS, windows: Path = WINDOWS, scenarios: Path = SCENARIO_DIR) -> list[str]:
    """The datasets as the files they are, as when their folders are opened: each folder with what it is,
    its files with their size, rows and what they hold, and a few lines of them."""
    def where(path: Path) -> str:
        try:
            return str(path.relative_to(root))
        except ValueError:
            return str(path)

    def folder(name: str, note: str) -> list[str]:
        head = f"   {name}/".ljust(max(42, len(name) + 6))
        return [paint(fit(head, width), "label", colour) + paint(fit(note, max(width - len(head), 1)), "plain", colour)]

    def tree(entries: list[tuple[Path, str]], more: list[str] = ()) -> list[str]:
        out = []
        for i, (path, note) in enumerate(entries):
            branch = "└──" if i == len(entries) - 1 and not more else "├──"
            out.append(fit(f"   {branch} {path.name:<28} {size_of(path):>9}  {rows_in(path):>9}   {note}".rstrip(),
                           width))
        if more:
            out.append(fit(f"   └── {len(more)} more: " + ", ".join(more), width))
        return out

    home = str(Path.home())
    place = "~" + str(root)[len(home):] if str(root).startswith(home + os.sep) else str(root)
    lines = title(f"THE DATASETS AS FILES, in {place}",
                  "this repository: nothing is downloaded, and every number on these screens comes from these files",
                  colour, width)
    if scenarios.is_dir():
        names = sorted(p.name for p in scenarios.iterdir() if p.is_file())
        scripts = {entry[2] for entry in SCENARIOS.values()}
        lines += folder(where(scenarios), f"D4: the {sum(n in scripts for n in names)} scenarios, one script each, "
                                          f"and the helpers they share ({len(names)} files)")
        lines += [paint(line, "dim", colour) for line in textwrap.wrap(
            "  ".join(names), max(width - 7, 40), initial_indent="   └── ", subsequent_indent="       ",
            break_on_hyphens=False)]
    if results.is_file():
        noted = [(results.parent / name, note) for name, note in RESULT_NOTES.items()
                 if (results.parent / name).is_file()]
        more = sorted(p.name for p in results.parent.iterdir() if p.is_file() and p.name not in RESULT_NOTES)
        runs = summary(results, corpus, windows).get("runs", 0)
        lines += folder(where(results.parent), f"D4: the results of its {runs} runs, copied from the demo VM's "
                                               f"run outputs") + tree(noted, more)
    if corpus.is_file():
        first = read_jsonl(corpus, limit=1)
        entries = [(corpus, f"one row per image: its {len((first[0].get('features') or {}) if first else {})} "
                            f"features and the capabilities it used")]
        if (corpus.parent / "labels.jsonl").is_file():
            entries.append((corpus.parent / "labels.jsonl", "the capabilities each image used under Tetragon"))
        lines += folder(where(corpus.parent), "D1: ML-A's capability corpus") + tree(entries)
    demo = demo_hex(run)
    for w in ordered_sets(window_sets(windows), demo, run_policy(run))[0]:
        entries = [(w["path"] / name, note) for name, note in WINDOW_NOTES.items() if (w["path"] / name).is_file()]
        lines += folder(f"{where(w['path'].parent)}/{w['label']}", f"D2: ML-B's benign windows of {set_note(w, demo)}")
        lines += tree(entries)
    lines += folder(str(run), "the live demo's own data, written while it runs")
    lines.append(fit("   └── rec.jsonl (the sensor's events) · alerts.jsonl · log/violations.jsonl (the hash-chained "
                     "log) · envelopes/ · logs/", width))
    if results.is_file():
        lines += ["", paint(fit(f"   {results.name}, as stored (its header and one row):", width), "label", colour)]
        lines += [paint(fit(f"     {first_line(results, match)}", width), "dim", colour) for match in ("", "attack-1,")]
    row = next((r for r in read_jsonl(corpus) if "demo-app" in str(r.get("image"))), None) if corpus.is_file() else None
    if row:
        feats = dict(list((row.get("features") or {}).items())[:6])
        shown = json.dumps({"image": row.get("image"), "labels": row.get("labels"), "features": feats})
        lines += [paint(fit(f"   {corpus.name}, the demo app's row (some of its fields):", width), "label", colour),
                  paint(fit(f"     {shown[:-2]}, …}}, …}}", width), "dim", colour)]
    return lines


# --- page 1: the evaluation scenarios (D4) ----------------------------------------------------------------
def scenarios_page(width: int, colour: bool, results: Path = RESULTS) -> list[str]:
    rows = read_csv(results)
    if not rows:
        return [paint(f"no results file at {results}", "bad", colour)]
    runs = {k: 0 for k in KINDS}
    caught = {k: 0 for k in KINDS}
    for r in rows:
        kind = kind_of(r)
        runs[kind] += int(r.get("runs") or 0)
        caught[kind] += int(r.get("PROVBIND") or 0)
    lines = title(f"1  THE EVALUATION SCENARIOS (dataset D4): {len(rows)} scenarios × 5 runs = "
                  f"{sum(runs.values())} runs, on the demo app",
                  "testbed/scenarios/ · results: docs/figures/data/final-2026-10-09/detection_by_scenario.csv",
                  colour, width)
    lines += para(f"{runs['attack']} runtime-attack runs · {runs['trust']} trust-problem runs · "
                  f"{runs['benign']} benign runs · every payload is harmless test code", width, colour)
    what_w = max(width - 33, 30)
    groups = (("attack", "RUNTIME ATTACKS"), ("trust", "TRUST PROBLEMS"), ("benign", "BENIGN RUNS"))
    for kind, heading in groups:
        mine = sorted((r for r in rows if kind_of(r) == kind), key=lambda r: r["scenario"])
        if not mine:
            continue
        lines.append("")
        label = f"   {heading} ({len(mine)} scenarios, {sum(int(r.get('runs') or 0) for r in mine)} runs)"
        lines.append(paint(fit(label, what_w + 18).ljust(what_w + 19) + "PROVBIND", "label", colour))
        for r in mine:
            what = SCENARIOS.get(r["scenario"], (kind, f"({r.get('test_plan_id')})", ""))[1]
            n, hit = int(r.get("runs") or 0), int(r.get("PROVBIND") or 0)
            if kind == "benign":
                result, style = f"{hit} of {n} flagged", "ok" if hit == 0 else "bad"
            else:
                result, style = f"{hit} of {n} caught", "ok" if hit == n else "bad" if hit == 0 else "high"
            text = f"   {r['scenario']:<15}{fit(what, what_w):<{what_w}} "
            lines.append(paint(text, "plain", colour) + paint(result, style, colour))
    lines += [""] + para(f"PROVBIND caught {caught['attack']} of {runs['attack']} runtime attacks and "
                         f"{caught['trust']} of {runs['trust']} trust problems, and flagged {caught['benign']} of "
                         f"{runs['benign']} benign runs.", width, colour)
    missed = [r["scenario"] for r in rows if r.get("truth") == "malicious" and int(r.get("PROVBIND") or 0) == 0]
    if missed:
        lines += para(f"Missed by design or by its signals: {', '.join(missed)} (report, Experiment 2).",
                      width, colour, "dim")
    return lines


# --- page 2: ML-A's capability corpus (D1) -----------------------------------------------------------------
def images_page(width: int, colour: bool, corpus: Path = CORPUS) -> list[str]:
    rows = read_jsonl(corpus)
    if not rows:
        return [paint(f"no corpus at {corpus}", "bad", colour)]
    labels = [lab for r in rows for lab in r.get("labels") or []]
    per = Counter(labels)
    learned = sorted(c for c, n in per.items() if n >= LEARNED_FROM)
    nfeat = len(rows[0].get("features") or {})
    lines = title(f"2  ML-A'S CAPABILITY CORPUS (dataset D1): {len(rows)} images, each run twice for 120 s "
                  f"under Tetragon", "ml/data/dataset.jsonl (labels in ml/data/labels.jsonl)", colour, width)
    lines += para(f"{nfeat} features per image (the image, its packages, its closure, its deployment) · "
                  f"{len(per)} distinct capabilities, {len(labels) / len(rows):.2f} per image", width, colour)
    lines += para(f"learned: the {len(learned)} used by {LEARNED_FROM} or more images ({', '.join(learned)})",
                  width, colour)
    lines.append("")
    lines.append(paint(fit(f"   {'image':<28} {'capabilities it used':<52} both runs", width), "label", colour))
    for r in rows:
        caps = ", ".join(c.replace("CAP_", "") for c in r.get("labels") or []) or "none"
        agree = "agree" if not r.get("disagreement_fraction") else f"differ ({r['disagreement_fraction']:.0%})"
        image = str(r.get("image"))
        mark = "  ← our demo app" if "demo-app" in image else ""
        lines.append(fit(f"   {image:<28} {caps:<52} {agree}{mark}", width))
    sample = next((r for r in rows if "demo-app" in str(r.get("image"))), rows[0])
    feats = sample.get("features") or {}
    shown = ", ".join(f"{k}={v:g}" if isinstance(v, (int, float)) else f"{k}={v}" for k, v in list(feats.items())[:8])
    lines += ["", paint(f"   one sample row ({sample.get('image')}):", "label", colour)]
    lines += [paint(f"     {part}", "dim", colour) for part in
              textwrap.wrap(f"labels {sample.get('labels')}; features {shown}, … ({len(feats)} in all)",
                            max(width - 5, 40))]
    return lines


# --- page 3: ML-B's benign windows (D2) --------------------------------------------------------------------
def windows_page(width: int, colour: bool, folder: Path = WINDOWS, run: Path | None = None) -> list[str]:
    sets = window_sets(folder)
    if not sets:
        return [paint(f"no windows in {folder}", "bad", colour)]
    lines = title("3  ML-B'S BENIGN WINDOWS (dataset D2): the demo app under ordinary load",
                  "ml/data/mlb/<image digest>[-opt]/train.jsonl, validation.jsonl, heldout.jsonl", colour, width)
    demo = demo_hex(run)
    ordered, first = ordered_sets(sets, demo, run_policy(run))
    for w in ordered:
        lines += para(f"{w['label']} ({set_note(w, demo)}): {w['train']} windows to train, {w['validation']} to set "
                      f"the threshold, {w['heldout']} held out (a second run, an hour later)"
                      + ("  ← same image and settings as the demo" if w is first else ""), width, colour)
    lines += para(f"a window: one process's conforming events over up to 30 s; the Isolation Forest scores "
                  f"its {(first or ordered[0])['features']} features", width, colour)
    sample = read_jsonl((first or ordered[0])["path"] / "train.jsonl", limit=1)
    if sample:
        w = sample[0]
        feats = w.get("features") or {}
        shown = ", ".join(f"{k}={v:g}" if isinstance(v, (int, float)) else f"{k}={v}" for k, v in feats.items())
        lines += ["", paint(f"   one sample window ({w.get('exe')}, {w.get('events')} events, "
                            f"{w.get('start', '')[:19]}):", "label", colour)]
        lines += [paint(f"     {part}", "dim", colour) for part in textwrap.wrap(shown, max(width - 5, 40))]
    return lines


# --- page 4: the demo image's signed evidence -------------------------------------------------------------
def demo_hex(run: Path | None) -> str:
    """The 64 hex digits of the demo image in the run folder (the name of its envelope), or ''."""
    if run is None or not (run / "envelopes").is_dir():
        return ""
    for path in sorted((run / "envelopes").glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and doc.get("packages") and HEX64.fullmatch(path.stem):
            return path.stem
    return ""


def run_policy(run: Path | None) -> str:
    """The sensor policy set of the run folder's last plan (scripts/live-demo.sh), else the default, opt."""
    plans = [e for e in read_jsonl(run / "logs" / "demo-steps.jsonl") if e.get("event") == "plan"] if run else []
    return str(((plans[-1] if plans else {}).get("settings") or {}).get("POLICY_SET") or "opt")


def demo_envelope(run: Path) -> dict | None:
    """The first envelope with packages in the run folder: the demo image's."""
    envs = sorted((run / "envelopes").glob("*.json")) if (run / "envelopes").is_dir() else []
    for path in envs:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and doc.get("packages"):
            return doc
    return None


def demo_page(width: int, colour: bool, run: Path) -> list[str]:
    env = demo_envelope(run)
    lines = title("4  THE DEMO IMAGE'S SIGNED EVIDENCE: what the live demo compiled its envelope from",
                  f"{run}/envelopes/ (make live-demo-evidence saves the SBOM, the provenance and the signatures)",
                  colour, width)
    if not env:
        return lines + [paint(f"   no envelope in {run} yet: run make live-demo first", "dim", colour)]
    image = env.get("image") or {}
    packages = env.get("packages") or {}
    lines.append(paint(fit(f"   {image.get('ref') or image.get('digest')}", width), "plain", colour))
    lines += para(f"{len(env.get('layers') or [])} layers · {len(env.get('files') or {}):,} files · "
                  f"{len(packages):,} packages in the SBOM · {len(env.get('closure') or [])} programs and "
                  f"libraries the entrypoint can reach", width, colour)
    if image.get("builder_id") or image.get("source_commit"):
        lines += para(f"built by {image.get('builder_id')} from commit {str(image.get('source_commit'))[:12]}"
                      + (f" · Rekor entry {image['rekor_log_index']}" if image.get("rekor_log_index") is not None
                         else ""), width, colour)
    lines += ["", paint("   the application's own packages, and the first of the system packages:", "label", colour)]
    by_depth = sorted(packages.items(), key=lambda kv: (not str(kv[0]).startswith("pkg:pypi/"),
                                                        (kv[1] or {}).get("depth") if isinstance((kv[1] or {}).get("depth"), int) else 99,
                                                        kv[0]))
    shown = []
    for purl, info in by_depth[:16]:
        depth = (info or {}).get("depth")
        name = package_name(purl) or str(purl)
        line = f"     {name:<36} depth {depth if depth is not None else '?'}"
        if STANDIN in str(purl):
            shown.append(paint(line + f"   ← our harmless stand-in for a compromised dependency", "high", colour))
        else:
            shown.append(line)
    lines += shown
    if len(packages) > 16:
        lines.append(paint(f"     … and {len(packages) - 16} more", "dim", colour))
    return lines


# --- all four on one screen, for the one-minute video (make live-demo-video) -------------------------------
def vlen(text: str) -> int:
    return len(ANSI.sub("", text))


def heading(text: str, source: str, colour: bool, width: int) -> list[str]:
    """A title and its source, without the blank line under them: the side panel is short of rows."""
    return ([paint(line, "title", colour) for line in textwrap.wrap(text, max(width, 40), subsequent_indent="   ")]
            + para(f"from {source}", width, colour, "dim"))


def side_panel(width: int, colour: bool, run: Path, corpus: Path = CORPUS, folder: Path = WINDOWS) -> list[str]:
    """Pages 2 to 4 in short, for beside the scenarios: the two training sets and the demo image."""
    lines: list[str] = []
    rows = read_jsonl(corpus)
    if rows:
        per = Counter(lab for r in rows for lab in r.get("labels") or [])
        learned = sorted(c.replace("CAP_", "") for c, n in per.items() if n >= LEARNED_FROM)
        lines += heading(f"2  ML-A'S CAPABILITY CORPUS (dataset D1): {len(rows)} images, each run twice for "
                         f"120 s under Tetragon", "ml/data/dataset.jsonl", colour, width)
        lines += para(f"{len(rows[0].get('features') or {})} features per image · {len(per)} distinct capabilities · "
                      f"learned: the {len(learned)} used by {LEARNED_FROM} or more images ({', '.join(learned)})",
                      width, colour)
        used = [r for r in rows if r.get("labels")]
        name_w = min(max((len(str(r.get("image"))) for r in used), default=10) + 2, 28)
        lines.append(paint(fit(f"   {'image':<{name_w}}capabilities it used", width), "label", colour))
        for r in used:
            image = str(r.get("image"))
            line = fit(f"   {fit(image, name_w - 1):<{name_w}}"
                       + ", ".join(c.replace("CAP_", "") for c in r.get("labels") or []), width)
            mark = "  ← our demo app" if "demo-app" in image and len(line) + 16 <= width else ""
            lines.append(paint(line, "plain", colour) + paint(mark, "high", colour))
        none = [str(r.get("image")) for r in rows if not r.get("labels")]
        if none:
            lines += para(f"none ({len(none)} images): {', '.join(none)}", width, colour, "dim")
    sets = window_sets(folder)
    if sets:
        demo = demo_hex(run)
        ordered, first = ordered_sets(sets, demo, run_policy(run))
        lines += [""] + heading("3  ML-B'S BENIGN WINDOWS (dataset D2): the demo app under ordinary load",
                                "ml/data/mlb/<image digest>[-opt]/", colour, width)
        name_w = max(len(w["label"]) for w in ordered) + 3
        counts = [f"{w['train']} · {w['validation']} · {w['heldout']}" for w in ordered]
        count_w = max(len(c) for c in counts + ["windows"]) + 3
        lines.append(paint(fit(f"   {'folder':<{name_w}}{'windows':<{count_w}}whose", width), "label", colour))
        for w, c in zip(ordered, counts):
            row = fit(f"   {w['label']:<{name_w}}{c:<{count_w}}{set_note(w, demo)}", width)
            mark = "  ← same image and settings as the demo" if w is first and len(row) + 39 <= width else ""
            lines.append(paint(row, "plain" if w is first or not first else "dim", colour) + paint(mark, "high", colour))
        lines += para(f"windows: to train · to set the threshold · held out (a second run, an hour later); "
                      f"{(first or ordered[0])['features']} features each, scored by an Isolation Forest", width, colour)
    lines += [""] + heading("4  THE DEMO IMAGE: what the live demo compiles its envelope from",
                            f"{run}/envelopes/ (the last run)", colour, width)
    env = demo_envelope(run)
    if not env:
        return lines + para("no envelope yet: run make live-demo once first", width, colour, "dim")
    image = env.get("image") or {}
    packages = env.get("packages") or {}
    lines.append(paint(fit(f"   {image.get('ref') or image.get('digest')}", width), "plain", colour))
    lines += para(f"{len(env.get('layers') or [])} layers · {len(env.get('files') or {}):,} files · "
                  f"{len(packages):,} packages in the SBOM · {len(env.get('closure') or [])} programs the "
                  f"entrypoint can reach", width, colour)
    standin = next(((purl, info) for purl, info in packages.items() if STANDIN in str(purl)), None)
    if standin:
        depth = (standin[1] or {}).get("depth")
        lines += para(f"{package_name(standin[0]) or STANDIN}" + (f" (depth {depth})" if depth is not None else "")
                      + ": our harmless stand-in for a compromised dependency", width, colour, "high")
    return lines


def video_page(width: int, colour: bool, run: Path, results: Path = RESULTS) -> list[str]:
    """The four datasets on one screen: the scenarios on the left, pages 2 to 4 in short beside them."""
    if width < VIDEO_WIDE:
        return scenarios_page(width, colour, results) + [""] + side_panel(width, colour, run)
    left_w = min(110, (width - 3) * 56 // 100)
    right_w = width - 3 - left_w
    left, right = scenarios_page(left_w, colour, results), side_panel(right_w, colour, run)
    bar = paint("│", "dim", colour)
    out = []
    for i in range(max(len(left), len(right))):
        part = left[i] if i < len(left) else ""
        out.append((part + " " * max(left_w - vlen(part), 0) + f" {bar} " + (right[i] if i < len(right) else ""))
                   .rstrip())
    return out


@lru_cache(maxsize=None)
def summary(results: Path = RESULTS, corpus: Path = CORPUS, folder: Path = WINDOWS) -> dict:
    """The numbers the board shows beside the demo, from the same files as the pages: the evaluation's
    runs and results (D4) and the two training sets (D1, D2). Read once: they do not change during a demo."""
    out: dict = {}
    rows = read_csv(results)
    if rows:
        runs, hits = Counter(), Counter()
        for r in rows:
            runs[kind_of(r)] += int(r.get("runs") or 0)
            hits[kind_of(r)] += int(r.get("PROVBIND") or 0)
        bad = runs["attack"] + runs["trust"]
        caught, flagged = hits["attack"] + hits["trust"], hits["benign"]
        precision = caught / (caught + flagged) if caught + flagged else 0.0
        recall = caught / bad if bad else 0.0
        per = {int(r.get("runs") or 0) for r in rows}
        out.update(scenarios=len(rows), runs=sum(runs.values()), per_scenario=per.pop() if len(per) == 1 else None,
                   attack_runs=runs["attack"], trust_runs=runs["trust"], benign_runs=runs["benign"],
                   bad_runs=bad, caught=caught, flagged=flagged,
                   f1=2 * precision * recall / (precision + recall) if precision + recall else 0.0)
    images = read_jsonl(corpus)
    if images:
        out.update(images=len(images), image_features=len(images[0].get("features") or {}))
    sets = window_sets(folder)
    if sets:
        out.update(windows=sum(w["total"] for w in sets), window_sets=len(sets), window_features=sets[0]["features"])
    return out


def pages(width: int, colour: bool, run: Path) -> dict[str, list[str]]:
    return {"files": files_page(width, colour, run), "scenarios": scenarios_page(width, colour),
            "images": images_page(width, colour),
            "windows": windows_page(width, colour, run=run), "demo": demo_page(width, colour, run)}


def header(colour: bool, width: int) -> list[str]:
    note = "   every number below comes from a file in this repository"
    return [paint(" PROVBIND · the data we used", "head", colour)
            + paint(note if width >= 28 + len(note) else "", "dim", colour),
            paint("─" * width, "dim", colour), ""]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.demo_data", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--step", action="store_true", help="one page at a time, Enter for the next")
    ap.add_argument("--page", choices=PAGES, action="append", help="only this page (repeatable)")
    ap.add_argument("--video", action="store_true",
                    help="all four on one screen, for the one-minute video (make live-demo-video)")
    ap.add_argument("--run", default=os.environ.get("PROVBIND_RUN", "./run-demo"),
                    help="the live demo's run folder, for the demo page (default $PROVBIND_RUN or ./run-demo)")
    ap.add_argument("--width", type=int, help="columns (default: the terminal's)")
    ap.add_argument("--no-color", action="store_true", help="plain text")
    args = ap.parse_args(argv)
    colour = sys.stdout.isatty() and not args.no_color
    width = args.width or shutil.get_terminal_size((110, 40)).columns
    if args.video:
        for line in header(colour, width) + video_page(width, colour, Path(args.run)):
            print(line)
        return 0
    chosen = args.page or list(PAGES)
    all_pages = pages(width, colour, Path(args.run))
    for i, name in enumerate(chosen):
        if args.step and colour:
            print("\033[2J\033[H", end="")
        if args.step or i == 0:
            for line in header(colour, width):
                print(line)
        for line in all_pages[name]:
            print(line)
        if args.step and i + 1 < len(chosen):
            try:
                input(paint(f"\n   [Enter: page {i + 2} of {len(chosen)}, {chosen[i + 1]}]", "dim", colour))
            except EOFError:
                print()
        elif i + 1 < len(chosen):
            print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
