"""eval/save_evidence.py: the demo image's signed evidence, saved and verified (make live-demo-evidence)."""
import base64
import json
import subprocess

import pytest

from compiler.evidence import CYCLONEDX, SLSA_V1, Cosign, EvidenceError
from eval import save_evidence as se

HEX = "ab" * 32
REF = f"localhost:5001/demo-app@sha256:{HEX}"
BUNDLE = '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{}}\n'


def envelope(predicate_type, predicate, hex_digest=HEX):
    stmt = {"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate_type,
            "subject": [{"name": "localhost:5001/demo-app", "digest": {"sha256": hex_digest}}],
            "predicate": predicate}
    return json.dumps({"payloadType": "application/vnd.in-toto+json",
                       "payload": base64.b64encode(json.dumps(stmt).encode()).decode(),
                       "signatures": [{"sig": "MEUC"}]}) + "\n"


def fake_cosign(outputs, calls, offline=False):
    """A Cosign whose commands answer from `outputs`, keyed by --type (or "download")."""
    def run(cmd, **_):
        calls.append(cmd)
        key = cmd[cmd.index("--type") + 1] if "--type" in cmd else cmd[1]
        code, out = outputs.get(key, (1, ""))
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr="" if code == 0 else "Error: none found")
    return Cosign("pipeline/keys/cosign.pub", offline=offline, run=run)


def demo_run(tmp_path):
    run = tmp_path / "run-demo"
    (run / "contexts").mkdir(parents=True)
    (run / "envelopes").mkdir()
    (run / "contexts" / f"{HEX}.json").write_text(json.dumps({"rekor_log_index": 3034621996, "checks": {}}))
    (run / "envelopes" / f"{HEX}.json").write_text(json.dumps({"image": {"rekor_log_index": 3034621996}}))
    return run


SBOM = {"bomFormat": "CycloneDX", "components": [{"name": "requestz-helper", "version": "0.1.0"}]}
PROV = {"buildDefinition": {"buildType": "local"}, "runDetails": {"builder": {"id": "builders/local@v1"}}}
GOOD = {"cyclonedx": (0, envelope(CYCLONEDX, SBOM)), "slsaprovenance1": (0, envelope(SLSA_V1, PROV)),
        "download": (0, BUNDLE)}


def test_saves_the_verified_sbom_provenance_signatures_and_the_runs_records(tmp_path):
    calls, out = [], tmp_path / "evidence"
    written = se.save(REF, demo_run(tmp_path), out, fake_cosign(GOOD, calls))
    assert json.loads((out / "sbom.json").read_text()) == SBOM
    assert json.loads((out / "provenance.json").read_text()) == PROV
    assert (out / "attestations" / "cyclonedx.jsonl").read_text() == GOOD["cyclonedx"][1]   # the signed form
    assert (out / "signature-bundles.jsonl").read_text() == BUNDLE
    assert (out / "contexts" / f"{HEX}.json").exists() and (out / "envelopes" / f"{HEX}.json").exists()
    readme = (out / "README.txt").read_text()
    assert REF in readme and "https://search.sigstore.dev/?logIndex=3034621996" in readme
    assert "README.txt" in written and "sbom.json" in written
    verify = [c for c in calls if c[1] == "verify-attestation"]
    assert [c[c.index("--type") + 1] for c in verify] == ["cyclonedx", "slsaprovenance1"]
    assert all(c[c.index("--key") + 1] == "pipeline/keys/cosign.pub" and c[-1] == REF for c in verify)


def test_an_attestation_for_another_image_is_refused(tmp_path):
    other = dict(GOOD, cyclonedx=(0, envelope(CYCLONEDX, SBOM, hex_digest="cd" * 32)))
    with pytest.raises(EvidenceError, match="no cyclonedx attestation is bound"):
        se.save(REF, demo_run(tmp_path), tmp_path / "evidence", fake_cosign(other, []))
    assert not (tmp_path / "evidence" / "sbom.json").exists()


def test_an_attestation_that_does_not_verify_stops_the_save(tmp_path):
    bad = dict(GOOD, slsaprovenance1=(1, ""))
    with pytest.raises(EvidenceError):
        se.save(REF, demo_run(tmp_path), tmp_path / "evidence", fake_cosign(bad, []))
    assert not (tmp_path / "evidence" / "provenance.json").exists()


def test_offline_the_signature_bundles_are_skipped_and_the_readme_says_why(tmp_path):
    calls, out = [], tmp_path / "evidence"
    written = se.save(REF, demo_run(tmp_path), out, fake_cosign(GOOD, calls, offline=True))
    assert "signature-bundles.jsonl" not in written and not (out / "signature-bundles.jsonl").exists()
    assert "not saved: offline" in (out / "README.txt").read_text()
    assert all("--insecure-ignore-tlog=true" in c for c in calls)        # verified as the compiler does


def test_main_refuses_a_private_key_and_a_ref_without_digest(tmp_path, capsys):
    assert se.main(["--key", "pipeline/keys/cosign.key", "--ref", REF]) == 2
    assert "public key" in capsys.readouterr().err
    assert se.main(["--ref", "localhost:5001/demo-app:latest", "--out", str(tmp_path / "x")]) == 1
    assert "no @sha256: digest" in capsys.readouterr().err
