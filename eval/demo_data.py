"""The data we used, for the audience of the live demo (docs/LIVE-DEMO.md).

    python -m eval.demo_data --step                 # one dataset per page, Enter for the next (make live-demo-data)
    python -m eval.demo_data                        # every page at once
    python -m eval.demo_data --page scenarios       # one page: scenarios, images, windows or demo

Every number comes from a file in this repository (or, for the demo page, the live demo's run folder):

1. scenarios: the evaluation's 19 scenarios, 5 runs each (dataset D4, testbed/scenarios/), with what each
   one does and what PROVBIND did in its 5 runs (docs/figures/data/final-2026-10-09/detection_by_scenario.csv).
2. images: ML-A's capability corpus (dataset D1, ml/data/dataset.jsonl): 22 images, the capabilities each
   used under Tetragon, and one sample row.
3. windows: ML-B's benign windows (dataset D2, ml/data/mlb/<digest>/): how many, and one sample window.
4. demo: the demo image's signed evidence as the live demo compiled it (run-demo/envelopes/): its layers,
   files and SBOM packages, with the stand-in compromised package marked.

It only reads.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import sys
import textwrap
from collections import Counter
from pathlib import Path

from eval.demo_view import COLOURS, RESET, package_name

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "figures" / "data" / "final-2026-10-09" / "detection_by_scenario.csv"
CORPUS = ROOT / "ml" / "data" / "dataset.jsonl"
WINDOWS = ROOT / "ml" / "data" / "mlb"
PAGES = ("scenarios", "images", "windows", "demo")
STANDIN = "requestz-helper"           # the harmless stand-in for a compromised dependency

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


def count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as f:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 16), b""))
    except OSError:
        return 0


# --- page 1: the evaluation scenarios (D4) ----------------------------------------------------------------
def scenarios_page(width: int, colour: bool, results: Path = RESULTS) -> list[str]:
    rows = read_csv(results)
    if not rows:
        return [paint(f"no results file at {results}", "bad", colour)]
    runs = {k: 0 for k in KINDS}
    caught = {k: 0 for k in KINDS}
    for r in rows:
        kind = SCENARIOS.get(r["scenario"], ("attack" if r.get("truth") == "malicious" else "benign",))[0]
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
        mine = sorted((r for r in rows if SCENARIOS.get(r["scenario"], ("attack" if r.get("truth") == "malicious"
                                                                         else "benign",))[0] == kind),
                      key=lambda r: r["scenario"])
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
    learned = sorted(c for c, n in per.items() if n >= 3)
    nfeat = len(rows[0].get("features") or {})
    lines = title(f"2  ML-A'S CAPABILITY CORPUS (dataset D1): {len(rows)} images, each run twice for 120 s "
                  f"under Tetragon", "ml/data/dataset.jsonl (labels in ml/data/labels.jsonl)", colour, width)
    lines += para(f"{nfeat} features per image (the image, its packages, its closure, its deployment) · "
                  f"{len(per)} distinct capabilities, {len(labels) / len(rows):.2f} per image", width, colour)
    lines += para(f"learned: the {len(learned)} used by 3 or more images ({', '.join(learned)})", width, colour)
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
def windows_page(width: int, colour: bool, folder: Path = WINDOWS) -> list[str]:
    images = sorted(p for p in folder.glob("*") if p.is_dir()) if folder.is_dir() else []
    if not images:
        return [paint(f"no windows in {folder}", "bad", colour)]
    lines = title("3  ML-B'S BENIGN WINDOWS (dataset D2): the demo image under ordinary load",
                  "ml/data/mlb/<image digest>/train.jsonl, validation.jsonl, heldout.jsonl", colour, width)
    for image in images:
        counts = {name: count_lines(image / f"{name}.jsonl") for name in ("train", "validation", "heldout")}
        lines += para(f"image sha256:{image.name[:12]}…: {counts['train']} windows to train, "
                      f"{counts['validation']} to set the threshold, {counts['heldout']} held out "
                      f"(a second run, an hour later)", width, colour)
    lines += para("a window: one process's conforming events over up to 30 s; the Isolation Forest scores "
                  "its 20 features", width, colour)
    sample = read_jsonl(images[0] / "train.jsonl", limit=1)
    if sample:
        w = sample[0]
        feats = w.get("features") or {}
        shown = ", ".join(f"{k}={v:g}" if isinstance(v, (int, float)) else f"{k}={v}" for k, v in feats.items())
        lines += ["", paint(f"   one sample window ({w.get('exe')}, {w.get('events')} events, "
                            f"{w.get('start', '')[:19]}):", "label", colour)]
        lines += [paint(f"     {part}", "dim", colour) for part in textwrap.wrap(shown, max(width - 5, 40))]
    return lines


# --- page 4: the demo image's signed evidence -------------------------------------------------------------
def demo_page(width: int, colour: bool, run: Path) -> list[str]:
    envs = sorted((run / "envelopes").glob("*.json")) if (run / "envelopes").is_dir() else []
    env = None
    for path in envs:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and doc.get("packages"):
            env = doc
            break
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


def pages(width: int, colour: bool, run: Path) -> dict[str, list[str]]:
    return {"scenarios": scenarios_page(width, colour), "images": images_page(width, colour),
            "windows": windows_page(width, colour), "demo": demo_page(width, colour, run)}


def header(colour: bool, width: int) -> list[str]:
    note = "   every number below comes from a file in this repository"
    return [paint(" PROVBIND · the data we used", "head", colour)
            + paint(note if width >= 28 + len(note) else "", "dim", colour),
            paint("─" * min(width, 120), "dim", colour), ""]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.demo_data", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--step", action="store_true", help="one page at a time, Enter for the next")
    ap.add_argument("--page", choices=PAGES, action="append", help="only this page (repeatable)")
    ap.add_argument("--run", default=os.environ.get("PROVBIND_RUN", "./run-demo"),
                    help="the live demo's run folder, for the demo page (default $PROVBIND_RUN or ./run-demo)")
    ap.add_argument("--width", type=int, help="columns (default: the terminal's)")
    ap.add_argument("--no-color", action="store_true", help="plain text")
    args = ap.parse_args(argv)
    colour = sys.stdout.isatty() and not args.no_color
    width = args.width or shutil.get_terminal_size((110, 40)).columns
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
