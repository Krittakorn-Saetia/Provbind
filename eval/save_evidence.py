"""Save the demo image's signed evidence into one folder, verified as it is saved.

    python -m eval.save_evidence [--ref REF@DIGEST] [--run ./run-demo] [--out DIR] [--key pipeline/keys/cosign.pub]
    make live-demo-evidence

What the folder gets:
- sbom.json and provenance.json: the SBOM and the build provenance, pulled from the registry with
  `cosign verify-attestation`, so each is checked against the public key and bound to the image's
  digest as it is saved (the same calls and checks as PROVBIND's compiler, compiler/evidence.py);
- attestations/: cosign's signed output for both, as it printed them;
- signature-bundles.jsonl: the image's signature bundles, with their Rekor entries;
- contexts/ and envelopes/: the last demo run's verification records and envelopes, copied;
- README.txt: what each file is, and the web address of the signature's Rekor entry.

The image is the demo deployment's, unless --ref names one. No private key is read: only the public
key is passed to cosign. PROVBIND_OFFLINE=1 verifies without the transparency log, as the compiler
does. Prints the folder on stdout; logs go to stderr.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from compiler.evidence import CYCLONEDX, SLSA_V1, Cosign, EvidenceError, newest_binding

PREDICATES = (("cyclonedx", CYCLONEDX, "sbom.json"), ("slsaprovenance1", SLSA_V1, "provenance.json"))


def log(msg: str) -> None:
    print(f"[save_evidence] {msg}", file=sys.stderr)


def deployment_ref(namespace: str, deploy: str, run=subprocess.run) -> str:
    """The image the demo deployment runs, as written in its spec (the demo deploys by ref@digest)."""
    try:
        out = run(["kubectl", "-n", namespace, "get", "deployment", deploy, "-o",
                   "jsonpath={.spec.template.spec.containers[0].image}"], capture_output=True, text=True)
    except FileNotFoundError:
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def hex_of(ref: str) -> str:
    return ref.split("@sha256:", 1)[1] if "@sha256:" in ref else ""


def rekor_index(run_dir: Path, hex_digest: str):
    for path, keys in ((run_dir / "contexts" / f"{hex_digest}.json", ("rekor_log_index",)),
                       (run_dir / "envelopes" / f"{hex_digest}.json", ("image", "rekor_log_index"))):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            for k in keys:
                value = value[k]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if value is not None:
            return value
    return None


def save(ref: str, run_dir: Path, out: Path, cosign: Cosign) -> list[str]:
    """Pull, verify and write the evidence for `ref` into `out`. Returns the names written."""
    hex_digest = hex_of(ref)
    if not hex_digest:
        raise ValueError(f"{ref!r} has no @sha256: digest; pass --ref <ref>@sha256:<digest>")
    out.mkdir(parents=True, exist_ok=True)
    (out / "attestations").mkdir(exist_ok=True)
    written = []
    for predicate, predicate_type, name in PREDICATES:
        raw = cosign.verify_attestation(ref, predicate)          # raises EvidenceError if it does not verify
        (out / "attestations" / f"{predicate}.jsonl").write_text(raw, encoding="utf-8")
        stmt = newest_binding(raw, hex_digest, predicate_type)
        if stmt is None:
            raise EvidenceError(f"no {predicate} attestation is bound to sha256:{hex_digest[:12]}")
        (out / name).write_text(json.dumps(stmt.get("predicate"), indent=2) + "\n", encoding="utf-8")
        written += [name, f"attestations/{predicate}.jsonl"]
    bundles = cosign.download_signature(ref)          # "" offline or on failure, never an error
    if bundles.strip():
        (out / "signature-bundles.jsonl").write_text(bundles, encoding="utf-8")
        written.append("signature-bundles.jsonl")
    for sub in ("contexts", "envelopes"):
        if (run_dir / sub).is_dir():
            shutil.copytree(run_dir / sub, out / sub, dirs_exist_ok=True)
            written.append(f"{sub}/")
    index = rekor_index(run_dir, hex_digest)
    lines = [
        "PROVBIND demo: the signed evidence of one image",
        f"image:      {ref}",
        f"saved:      {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "sbom.json                the SBOM (CycloneDX), verified against the public key and bound to the digest",
        "provenance.json          the build provenance (SLSA v1: builder, commit), verified the same way",
        "attestations/            cosign's signed output for both, as it printed them",
        "signature-bundles.jsonl  the image's signature bundles, with their Rekor entries"
        + ("" if "signature-bundles.jsonl" in written else " (not saved: offline, or cosign could not download them)"),
        "contexts/                the last demo run's verification records (the 5 checks)",
        "envelopes/               the last demo run's compiled envelopes",
    ]
    if index is not None:
        lines += ["", f"The signature's public Rekor entry: https://search.sigstore.dev/?logIndex={index}"]
    (out / "README.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    written.append("README.txt")
    return written


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.save_evidence", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", help="the image as ref@sha256:<digest> (default: the demo deployment's image)")
    ap.add_argument("--run", default="./run-demo", help="the demo run folder to copy records from (default ./run-demo)")
    ap.add_argument("--out", help="the folder to write (default ~/provbind-evidence/<date-time>)")
    ap.add_argument("--key", default=os.environ.get("PROVBIND_KEY", "pipeline/keys/cosign.pub"),
                    help="the PUBLIC key to verify with (default pipeline/keys/cosign.pub)")
    ap.add_argument("--namespace", default=os.environ.get("NAMESPACE", "demo"))
    ap.add_argument("--deploy", default=os.environ.get("DEPLOY", "demo-app"))
    args = ap.parse_args(argv)
    if args.key.endswith(".key"):
        log("--key must be the public key (.pub); a private key is never needed")
        return 2
    ref = args.ref or deployment_ref(args.namespace, args.deploy)
    if not ref:
        log(f"no image found for deployment {args.namespace}/{args.deploy}; pass --ref <ref>@sha256:<digest>")
        return 1
    out = Path(os.path.expanduser(args.out or f"~/provbind-evidence/{time.strftime('%Y%m%d-%H%M%S')}"))
    cosign = Cosign(args.key, offline=os.environ.get("PROVBIND_OFFLINE") == "1")
    log(f"pulling and verifying the evidence of {ref}")
    try:
        written = save(ref, Path(args.run), out, cosign)
    except (EvidenceError, ValueError, RuntimeError) as e:
        log(f"failed: {e}")
        return 1
    for name in written:
        log(f"saved {name}")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
