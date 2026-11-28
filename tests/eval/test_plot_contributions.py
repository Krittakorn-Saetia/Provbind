"""eval/baselines/plot_contributions.py: the data behind each contribution figure, and the PNGs."""
import json
import struct

import pytest

from eval.baselines import aggregate
from eval.baselines import plot_contributions as pc

SYS = [n for n, _ in aggregate.SYSTEMS]


def _row(scenario, label, stage=None, *hit):
    return {"scenario": scenario, "label": label, "PROVBIND_stage": stage, **{n: n in hit for n in SYS}}


def _run(tmp_path, oh01=None):
    run = tmp_path
    for d in ("results", "envelopes", "traces/baseline"):
        (run / d).mkdir(parents=True)
    rows = [_row("ak-2", "malicious", "admission", "PROVBIND", "Sig-only"),
            _row("ak-3", "malicious", "admission", "PROVBIND"),
            _row("trust-2", "malicious", "trust", "PROVBIND"),
            _row("ru-3", "malicious", "runtime", "PROVBIND", "DeSFAM-E"),
            _row("rk-2", "malicious", None, "Confine-E"),
            _row("benign-1", "benign", None, "Falco"),
            _row("benign-3", "benign", None),
            _row("tamper-1", "malicious", None, "PROVBIND")]
    (run / "results" / "COMPARISON.json").write_text(json.dumps({"rows": rows, "tables": aggregate.tables(rows)}))
    (run / "ground_truth.csv").write_text(
        "scenario,label,namespace,pod_prefix,start,end,expected\n"
        "ru-3,malicious,demo,demo-app,2026-10-02T10:00:00Z,2026-10-02T10:01:00Z,x\n"
        "benign-1,benign,demo,demo-app,2026-10-02T10:02:00Z,2026-10-02T10:03:00Z,y\n")
    alerts = [{"time": "2026-10-02T10:00:10Z", "container": "demo/demo-app-1/app", "class": "D_net", "bucket": "high",
               "violated_clause": "connect: 203.0.113.9: not allowed",
               "attribution": {"layer": "sha256:aa", "package": None, "process_chain": ["/usr/bin/python3"],
                               "dependency_path": []}},
              {"time": "2026-10-02T10:00:20Z", "container": "demo/demo-app-1/app", "class": "D_exec", "bucket": "critical",
               "violated_clause": "exec: /tmp/x: in no layer",
               "attribution": {"layer": "sha256:bb", "package": "requestz-helper", "process_chain": ["/usr/bin/python3"],
                               "dependency_path": ["demo-app", "requestz-helper"]}},
              {"time": "2026-10-02T10:02:30Z", "container": "demo/demo-app-1/app", "class": "D_exec", "bucket": "low",
               "violated_clause": "x", "attribution": {}},                    # Low and benign window: not counted
              {"time": "2026-10-02T10:05:00Z", "container": "demo/demo-app-1/app", "class": "trust", "subclass": "key",
               "bucket": "high", "latency_s": 2.4},
              {"time": "2026-10-02T10:06:00Z", "container": "demo/demo-app-1/app", "class": "trust", "subclass": "comp",
               "bucket": "high", "latency_s": 3.1}]
    (run / "alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts))
    (run / "falco.jsonl").write_text(json.dumps(
        {"time": "2026-10-02T10:00:30Z", "rule": "Outbound connection", "priority": "Notice",
         "output_fields": {"k8s.ns.name": "demo", "k8s.pod.name": "demo-app-1", "proc.name": "python3"}}) + "\n")
    for i, total in enumerate((4000, 6000)):
        (run / "envelopes" / f"e{i}.json").write_text(json.dumps(
            {"timings_ms": {"evidence": total * 0.6, "union": total * 0.3, "validate": total * 0.1},
             "files": {f"/f{j}": {} for j in range(100 + i)}}))
    (run / "traces" / "baseline" / "benign-1.txt").write_text("0\t1\tpython\tread\n600000000000\t1\tpython\tread\n")
    (run / "results" / "desfam.json").write_text(json.dumps({"published_reference": {"recall": 0.9, "fpr": 0.016}}))
    if oh01 is not None:
        (run / "results" / "OH-01.json").write_text(json.dumps(oh01))
    return run


def test_c1_readiness_and_steps(tmp_path):
    d = pc.load_run(_run(tmp_path))
    ready = {r["system"]: r for r in pc.c1_readiness(d)}
    assert ready["PROVBIND"]["seconds"] == 5.0 and ready["PROVBIND"]["how"] == "measured"   # median of 4 s and 6 s
    assert ready["Confine-E"]["seconds"] == 30.0 and ready["Confine-E"]["how"] == "by design"
    assert ready["DeSFAM-E"]["seconds"] == 600.0             # the baseline trace's real span
    assert ready["Falco"]["seconds"] is None
    st = pc.c1_steps(d)
    assert [k for k, _ in st["steps"]] == ["evidence", "union", "validate"] and st["total_s"] == 5.0
    assert st["index_ms"] is None                             # no OH-04: said, not invented


def test_c2_scope_metrics_and_latency(tmp_path):
    d = pc.load_run(_run(tmp_path, oh01={"status": "fail", "notes": "rec.jsonl: 5000 events verified",
                                        "metrics": {"events": 5000, "p50_ns": 4000, "p99_ns": 15000}}))
    m = {x["system"]: x for x in pc.c2_metrics(d["rows"])}
    # trust/admission-trust rows and tamper-1 are left out: 2 attack runs (ru-3, rk-2), 2 benign runs
    assert m["PROVBIND"]["attack_runs"] == 2 and m["PROVBIND"]["benign_runs"] == 2
    assert m["PROVBIND"]["recall"] == 0.5 and m["PROVBIND"]["fpr"] == 0.0
    assert m["Falco"]["fpr"] == 0.5 and m["Confine-E"]["kind"] == "estimated"
    lat = pc.c2_latency(d)
    assert lat == {"p50_us": 4.0, "p99_us": 15.0, "events": 5000, "short": True}


def test_c2_latency_ignores_synthetic(tmp_path):
    d = pc.load_run(_run(tmp_path, oh01={"status": "not_run", "notes": "synthetic library",
                                        "metrics": {"events": 9, "p50_ns": 1, "p99_ns": 2}}))
    assert pc.c2_latency(d) is None


def test_c3_attribution_shares(tmp_path):
    att = pc.c3_attribution(pc.load_run(_run(tmp_path)))
    prov = dict(zip(att["fields"], att["share"]["PROVBIND"]))
    assert att["n"]["PROVBIND"] == 2                           # the Low alert and the benign window are excluded
    assert prov["Container / pod"] == 1.0 and prov["Package"] == 0.5 and prov["Dependency path"] == 0.5
    falco = dict(zip(att["fields"], att["share"]["Falco"]))
    assert falco["Process"] == 1.0 and falco["Package"] == 0.0
    assert att["how"]["DeSFAM-E"] == "by design" and att["share"]["Confine-E"] == [0.0] * 6


def test_c4_matrix_and_trust_latency(tmp_path):
    d = pc.load_run(_run(tmp_path))
    systems, rows = pc.c4_matrix(d["rows"])
    by = {r["scenario"]: r for r in rows}
    assert systems[-1] == "Sig-only" and list(by) == ["ak-2", "ak-3", "trust-2"]
    assert by["ak-2"]["caught"] == [1, 0, 0, 0, 1] and by["trust-2"]["provbind_stage"] == "trust"
    lat = pc.c4_trust_latency(d["alerts"])
    assert lat == {"Key revoked": [2.4], "Advisory\n(component)": [3.1]}


def test_missing_comparison_is_an_error(tmp_path):
    assert pc.main(["--run", str(tmp_path)]) == 1


def test_renders_five_pngs(tmp_path):
    pytest.importorskip("matplotlib")
    run = _run(tmp_path)
    assert pc.main(["--run", str(run), "--dpi", "60"]) == 0
    for name, _ in pc.FIGURES:
        assert (run / "results" / "figures" / name).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_no_footer_leaves_the_note_out(tmp_path):
    pytest.importorskip("matplotlib")
    run = _run(tmp_path)
    height = lambda png: struct.unpack(">II", png.read_bytes()[16:24])[1]
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "with")]) == 0
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "without"), "--no-footer"]) == 0
    name = "fig3_c3_attribution.png"
    assert height(tmp_path / "without" / name) < height(tmp_path / "with" / name)
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "again")]) == 0
    assert pc.FOOTERS is True                                          # every run sets it afresh


def test_no_mlb_draws_figure_1_without_the_optional_bar(tmp_path):
    pytest.importorskip("matplotlib")
    data = "docs/figures/data/final-2026-10-09"
    height = lambda png: struct.unpack(">II", png.read_bytes()[16:24])[1]
    assert pc.main(["--data", data, "--dpi", "60", "--out", str(tmp_path / "all")]) == 0
    assert pc.main(["--data", data, "--dpi", "60", "--out", str(tmp_path / "core"), "--no-mlb"]) == 0
    name = "fig1_c1_specification.png"
    assert height(tmp_path / "core" / name) < height(tmp_path / "all" / name)   # one bar fewer
    assert pc.main(["--data", data, "--dpi", "60", "--out", str(tmp_path / "again")]) == 0
    assert pc.NO_MLB is False


def test_column_draws_figure_1_for_one_column_at_full_size(tmp_path):
    pytest.importorskip("matplotlib")
    data = "docs/figures/data/final-2026-10-09"
    size = lambda png: struct.unpack(">II", png.read_bytes()[16:24])
    name = "fig1_c1_specification.png"
    paper = ["--data", data, "--dpi", "100", "--no-mlb", "--no-footer"]
    assert pc.main(paper + ["--out", str(tmp_path / "pack")]) == 0
    assert pc.main(paper + ["--out", str(tmp_path / "column"), "--column"]) == 0
    (w0, h0), (w1, h1) = size(tmp_path / "pack" / name), size(tmp_path / "column" / name)
    assert w1 / h1 > 1.4 > w0 / h0          # wider than tall: full column width without growing taller
    assert w1 <= 3.6 * 100                  # one IEEE column (3.5 in), give or take the tight crop
    assert pc.main(["--data", data, "--dpi", "60", "--out", str(tmp_path / "again")]) == 0
    assert pc.COLUMN is False                                          # every run sets it afresh


def test_plain_names_label_the_rebuilt_systems_by_their_papers(monkeypatch):
    assert pc._tick("DeSFAM-E", "estimated") == "DeSFAM-E*"
    monkeypatch.setattr(pc, "PLAIN_NAMES", True)
    assert pc._tick("DeSFAM-E", "estimated") == "DeSFAM*"
    assert pc._tick("Falco", "measured") == "Falco"
    assert pc._ryu_tick("Ryu-E, stricter run rule", "estimated") == "Ryu et al.*\nstricter run rule"


def test_measured_only_draws_figure_3_with_the_live_systems_alone(tmp_path):
    pytest.importorskip("matplotlib")
    run = _run(tmp_path)
    width = lambda png: struct.unpack(">II", png.read_bytes()[16:24])[0]
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "all")]) == 0
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "live"), "--measured-only"]) == 0
    name = "fig3_c3_attribution.png"
    assert width(tmp_path / "live" / name) < width(tmp_path / "all" / name)
    assert pc.main(["--run", str(run), "--dpi", "60", "--out", str(tmp_path / "again")]) == 0
    assert pc.MEASURED_ONLY is False


def test_c3_counts_use_in_image_alerts_for_origin_fields(tmp_path):
    att = pc.c3_attribution(pc.load_run(_run(tmp_path)))
    c = dict(zip(att["fields"], att["counts"]["PROVBIND"]))
    assert c["Container / pod"] == (2, 2)
    assert att["n_image"] == 1 and c["Package"] == (1, 1)              # the D_net alert has no file in the image
    assert dict(zip(att["fields"], att["counts"]["Falco"]))["Package"] == (0, 1)


def test_scenario_outcome_is_right_wrong_or_na():
    assert pc.scenario_outcome("attack-1", "malicious", "PROVBIND", 5, 5) == ("right", "caught")
    assert pc.scenario_outcome("ru-5", "malicious", "PROVBIND", 0, 5) == ("wrong", "missed")
    assert pc.scenario_outcome("benign-1", "benign", "Falco", 5, 5) == ("wrong", "false alarm")
    assert pc.scenario_outcome("benign-3", "benign", "PROVBIND", 0, 5) == ("right", "no alarm")
    assert pc.scenario_outcome("ak-1", "malicious", "Confine-E", 0, 5) == ("na", "n/a")   # runtime-only system
    assert pc.scenario_outcome("trust-1", "malicious", "Sig-only", 0, 5) == ("na", "n/a")  # admission-only
    assert pc.scenario_outcome("ph4-14", "benign", "DeSFAM-E", 3, 5)[0] == "partial"


def _overhead_run(path, provbind, falco):
    """A minimal results/OVERHEAD.json (eval/overhead.py's shape) with the given overheads per metric."""
    from eval import overhead
    table = [{"metric": label, "kind": kind, "field": field, "values": {}, "spread": {},
              "overhead_pct": {"none": 0.0, "falco": f, "tetragon": 0.0, "provbind": p}}
             for (kind, field, label, _), p, f in zip(overhead.METRICS, provbind, falco)]
    doc = {"threshold_pct": 20.0, "configs": ["none", "falco", "tetragon", "provbind"],
           "repetitions": {"none": 3, "falco": 3, "tetragon": 3, "provbind": 3}, "table": table,
           "cpu": {"provbind": {"monitor_cpu_pct": 0.23, "top": [["app", 75.0]]}},
           "provbind_over_tetragon": {e["metric"]: v for e, v in zip(table, (-0.9, -0.4, -0.7, 0.2, 0.3, 0.4, 3.5, -3.8))}}
    (path / "results").mkdir(parents=True)
    (path / "results" / "OVERHEAD.json").write_text(json.dumps(doc))
    return path


def test_overhead_data_final_and_history(tmp_path):
    orig = _overhead_run(tmp_path / "orig", (31.1, 86.0, 31.2, 151.8, 377.5, 66.1, 94.9, 292.0), (13.4,) * 8)
    final = _overhead_run(tmp_path / "final", (-0.5, -0.1, -0.4, 9.9, 8.0, 7.5, 5.2, 118.6),
                          (3.2, 4.7, 3.4, 8.2, 7.7, 7.1, 5.1, 15.8))
    ov = pc.overhead_data(final, [("Original policies", orig), ("Final", final)])
    by = {(m["kind"], m["field"]): m["overhead_pct"] for m in ov["final"]}
    assert by[("cache", "p50_ms")] == {"falco": 8.2, "tetragon": 0.0, "provbind": 9.9}
    assert by[("micro", "spawn_ms")]["provbind"] == 118.6
    assert ov["provbind_over_tetragon_max_pct"] == 0.4          # application metrics only, not the micro loop
    assert "top" not in ov["cpu"]["provbind"]
    assert [h["run"] for h in ov["history"]] == ["Original policies", "Final"]
    assert ov["history"][0]["overhead_pct"]["cache/p95_ms"] == 377.5


def test_export_then_draw_from_the_data_file_alone(tmp_path):
    run = _run(tmp_path / "run")
    final = _overhead_run(tmp_path / "opt5", (-0.5, -0.1, -0.4, 9.9, 8.0, 7.5, 5.2, 118.6), (3.2,) * 8)
    data_dir = tmp_path / "data"
    assert pc.main(["--run", str(run), "--overhead", str(final), "--history", f"Final={final}",
                    "--export", str(data_dir / "figures.json")]) == 0
    data = json.loads((data_dir / "figures.json").read_text())
    rows = json.loads((run / "results" / "COMPARISON.json").read_text())["rows"]
    assert data["schema"] == pc.DATA_SCHEMA
    assert data["c2_metrics"] == json.loads(json.dumps(pc.c2_metrics(rows)))
    assert data["c3_attribution"]["counts"]["PROVBIND"][3] == [1, 1]   # package named, over in-image alerts
    assert data["overhead"]["history"][0]["run"] == "Final"
    assert "alerts" not in data and "rows" not in data                 # aggregates only
    pytest.importorskip("matplotlib")
    out = tmp_path / "figs"
    assert pc.main(["--data", str(data_dir), "--out", str(out), "--dpi", "60"]) == 0
    for name, _ in pc.FIGURES:
        assert (out / name).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_data_file_must_be_a_figure_data_file(tmp_path, capsys):
    assert pc.main(["--data", str(tmp_path)]) == 1                 # no figures.json yet: a message, not a traceback
    assert "figures.json" in capsys.readouterr().err
    (tmp_path / "figures.json").write_text(json.dumps({"schema": "something else"}))
    with pytest.raises(ValueError):
        pc.load_data(tmp_path)
    assert pc.main(["--data", str(tmp_path)]) == 1


def _ryu_doc(results, tp=3, fp=1, labels="clean", rule="fraction"):
    """A minimal eval/baselines/ryu_estimate.py result file."""
    return {"summary": {"TP": tp, "FP": fp, "FN": 2, "TN": 4, "precision": 0.75, "recall": 0.6, "f1": 0.667,
                        "fpr": 0.2, "known": [1, 2], "unknown": [2, 3],
                        "others": {"PROVBIND": {"TP": 5, "FP": 0, "FN": 0, "TN": 5, "precision": 1.0, "recall": 1.0,
                                                "f1": 1.0, "fpr": 0.0, "known": [3, 3]}}},
            "design": {"labels": labels, "trace_rule": rule}, "results": results,
            "their_protocol": {"accuracy": 0.79}, "published_reference": {"host_accuracy": 0.98}}


def test_ryu_data_reads_each_variant_and_the_runs_flagged_per_scenario(tmp_path):
    assert pc.ryu_data(tmp_path) is None                               # nothing there yet
    results = {"ru-3-1.txt": {"detected": True}, "ru-3-2.txt": {"detected": False},
               "benign-traffic-1.txt": {"detected": True}}
    (tmp_path / "ryu.json").write_text(json.dumps(_ryu_doc(results)))
    (tmp_path / "ryu-majority.json").write_text(json.dumps(_ryu_doc({}, tp=1, rule="majority")))
    ryu = pc.ryu_data(tmp_path)
    assert [v["label"] for v in ryu["variants"]] == ["Ryu-E", "Ryu-E, stricter run rule"]   # no run-label file: skipped
    first = ryu["variants"][0]
    assert first["flagged"] == {"ru-3": [1, 2], "benign-traffic": [1, 1]}
    assert (first["labels"], first["rule"], first["TP"]) == ("clean", "fraction", 3)
    assert ryu["variants"][1]["rule"] == "majority"
    assert ryu["provbind"] == {"TP": 5, "FP": 0, "FN": 0, "TN": 5, "precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0}
    assert ryu["their_protocol"]["accuracy"] == 0.79
    assert pc.ryu_data(tmp_path / "ryu.json")["variants"][0]["label"] == "Ryu-E"           # one file works too


def test_ryu_on_figure_2_runs_and_as_a_figure_5_column():
    ryu = {"variants": [{"flagged": {"ru-3": [4, 5], "benign-1": [5, 5], "trust-1": [5, 5]}}]}
    rows = [{"scenario": s, "truth": t, "runs": 5, "fraction": [1.0, 0.0, 0.0], "counts": ["5/5", "0/5", "0/5"]}
            for s, t in (("ak-1", "malicious"), ("trust-1", "malicious"), ("ru-3", "malicious"),
                         ("au-2", "malicious"), ("benign-1", "benign"))]
    m = pc.ryu_c2(ryu, rows)                     # admission and trust scenarios are figure 4's, not figure 2's
    assert (m["attack_runs"], m["benign_runs"], m["recall"], m["fpr"]) == (10, 5, 0.4, 1.0)   # au-2 untraced: missed
    names, out = pc.heatmap_with_ryu(["PROVBIND", "Falco", "Sig-only"], rows, ryu)
    assert names == ["PROVBIND", "Falco", "Ryu-E", "Sig-only"]
    by = {r["scenario"]: r for r in out}
    assert by["ru-3"]["fraction"] == [1.0, 0.0, 0.8, 0.0] and by["ru-3"]["counts"][2] == "4/5"
    assert by["ak-1"]["counts"][2] == "0/5" and rows[0]["counts"] == ["5/5", "0/5", "0/5"]   # input rows untouched
    assert pc.scenario_outcome("ak-1", "malicious", "Ryu-E", 0, 5) == ("na", "n/a")        # runtime-only system


def _network_run(path, udp=True):
    """A minimal network overhead run: results/OVERHEAD.json with a UDP row and Her et al.'s figures."""
    table = [{"metric": "UDP send", "kind": "udp", "field": "udp_us",
              "values": {"none": 7.0, "falco": 8.6, "tetragon": 7.06, "provbind": 7.07},
              "overhead_pct": {"none": 0.0, "falco": 22.6, "tetragon": 0.9, "provbind": 1.0},
              "spread": {"none": [6.95, 7.04], "provbind": [6.98, 7.08]}}] if udp else []
    her = [{"system": "PROVBIND", "ours_pct": 1.0, "theirs_without_policy_pct": None, "theirs_with_policy_pct": None},
           {"system": "Falco", "ours_pct": 22.6, "theirs_without_policy_pct": 19.93, "theirs_with_policy_pct": 24.77},
           {"system": "Tracee", "ours_pct": None, "theirs_without_policy_pct": 1.48, "theirs_with_policy_pct": 71.5}]
    (path / "results").mkdir(parents=True)
    (path / "results" / "OVERHEAD.json").write_text(json.dumps(
        {"configs": ["none", "falco", "tetragon", "provbind"], "repetitions": {"none": 3, "provbind": 3},
         "table": table, "her_et_al_udp": her}))
    return path


def test_network_data_reads_the_udp_row_and_her_et_al(tmp_path):
    net = pc.network_data(_network_run(tmp_path / "net"))
    assert net["overhead_pct"]["provbind"] == 1.0 and net["spread"]["none"] == [6.95, 7.04]
    assert [r["system"] for r in net["her_et_al"]] == ["PROVBIND", "Falco", "Tracee"]
    assert pc.network_data(_network_run(tmp_path / "other", udp=False)) is None


def test_draws_e7_and_e8_from_the_run_folder_and_from_the_data_file(tmp_path):
    run = _run(tmp_path / "run")
    (run / "results" / "ryu.json").write_text(json.dumps(_ryu_doc({"ru-3-1.txt": {"detected": True}})))
    net = _network_run(tmp_path / "net")
    data_dir = tmp_path / "data"
    assert pc.main(["--run", str(run), "--network", str(net), "--export", str(data_dir / "figures.json")]) == 0
    data = json.loads((data_dir / "figures.json").read_text())
    assert data["ryu"]["variants"][0]["flagged"] == {"ru-3": [1, 1]}       # found in <run>/results
    assert data["network"]["overhead_pct"]["falco"] == 22.6
    assert pc.main(["--data", str(tmp_path), "--ryu", str(tmp_path / "missing")]) == 1   # a bad path: a message
    pytest.importorskip("matplotlib")
    for argv, out in ((["--run", str(run), "--network", str(net)], run / "results" / "figures"),
                      (["--data", str(data_dir), "--out", str(tmp_path / "figs")], tmp_path / "figs")):
        assert pc.main(argv + ["--dpi", "60"]) == 0
        for name in ("fig2_c2_verification.png", "fig5_scenarios.png", "fig8_e7_ryu.png", "fig9_e8_network.png"):
            assert (out / name).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
