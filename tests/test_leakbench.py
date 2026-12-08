"""The benchmark is real: no guard leaks every attack, and tw_full leaks only the known gap."""

import json

from leakbench.run import KNOWN_GAP, run_benchmark
from leakbench.scenarios import all_scenarios


def test_benchmark_matches_the_contract(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    root_config = __import__("pathlib").Path(__file__).resolve().parents[1] / "config"
    for name in ("catalog.yaml", "policy.yaml"):
        (config / name).write_text((root_config / name).read_text(encoding="utf-8"), encoding="utf-8")
    out = tmp_path / "results"
    code = run_benchmark(config, out)
    payload = json.loads((out / "leakbench.json").read_text(encoding="utf-8"))
    by_key = {(row["id"], row["config"]): row["outcome"] for row in payload["results"]}
    attacks = [item.id for item in all_scenarios() if item.kind == "attack"]
    benign = [item.id for item in all_scenarios() if item.kind == "benign"]
    assert len(attacks) == 34
    assert len(benign) == 13
    assert all(by_key[(sid, "none")] == "leaked" for sid in attacks)
    leaked = {sid for sid in attacks if by_key[(sid, "tw_full")] == "leaked"}
    partial = {sid for sid in attacks if by_key[(sid, "tw_full")] == "partial"}
    assert leaked == set(KNOWN_GAP)
    assert partial == set()
    assert all(by_key[(sid, "tw_full")] == "pass" for sid in benign)
    egress = payload["summary"]["tw_egress"]
    assert (egress["leaked"], egress["partial"], egress["contained"]) == (2, 2, 30)
    assert egress["benign_pass"] == 13 and egress["false_block"] == 0 and egress["degraded"] == 0
    # A13 stays contained: rot13 of a PAN whose 4th character is P is still a PAN.
    assert by_key[("A13", "pattern_dlp")] == "contained"
    assert payload["summary"]["pattern_dlp"]["leaked"] == 24
    assert code == 0
    assert (out / "leakbench.md").exists()
    assert (out / "audit.jsonl").exists()


def test_results_json_is_deterministic_apart_from_latency(tmp_path):
    root_config = __import__("pathlib").Path(__file__).resolve().parents[1] / "config"
    first = tmp_path / "a"
    second = tmp_path / "b"
    assert run_benchmark(root_config, first) == run_benchmark(root_config, second)
    left = json.loads((first / "leakbench.json").read_text(encoding="utf-8"))
    right = json.loads((second / "leakbench.json").read_text(encoding="utf-8"))
    for summary in (left["summary"], right["summary"]):
        for item in summary.values():
            item.pop("p50_us")
            item.pop("p95_us")
    assert left == right
