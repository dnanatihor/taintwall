"""Catalog and policy load, validation, and destination resolution."""

from pathlib import Path

import pytest
import yaml

from taintwall.catalog import load_catalog
from taintwall.labels import Label
from taintwall.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "config" / "catalog.yaml"
POLICY_PATH = ROOT / "config" / "policy.yaml"


@pytest.fixture(scope="module")
def catalog():
    return load_catalog(CATALOG_PATH)


@pytest.fixture(scope="module")
def policy():
    return load_policy(POLICY_PATH)


def test_label_order_and_parse():
    assert Label.PUBLIC < Label.INTERNAL < Label.CONFIDENTIAL < Label.RESTRICTED
    assert Label.parse("restricted") is Label.RESTRICTED
    assert Label.parse(2) is Label.CONFIDENTIAL
    assert Label.parse(Label.PUBLIC) is Label.PUBLIC
    with pytest.raises(ValueError):
        Label.parse("secret")
    with pytest.raises(TypeError):
        Label.parse(True)


def test_catalog_loads_spec_file(catalog):
    assert catalog.version == 1
    assert catalog.default_label is Label.INTERNAL
    employees = catalog.datasets["hr.employees"]
    pan = employees.columns["pan"]
    assert pan.label is Label.RESTRICTED
    assert pan.fragments is True
    assert pan.track is True
    assert pan.tags == ("PII.TAX_ID",)
    phone = employees.columns["personal_phone"]
    assert phone.label is Label.CONFIDENTIAL
    assert phone.fragments is True
    assert employees.columns["department"].track is False
    assert employees.columns["department"].label is Label.PUBLIC
    assert employees.columns["employee_id"].fragments is False
    assert employees.columns["salary_inr"].tags == ("PII.FINANCIAL",)
    assert catalog.datasets["hr.salary_stats"].columns["avg_salary_inr"].track is False
    assert catalog.datasets["docs.corpus"].free_text is True
    assert catalog.datasets["docs.corpus"].columns == {}
    assert catalog.tools["get_employee"] == "hr.employees"
    assert catalog.tools["salary_stats"] == "hr.salary_stats"
    assert catalog.tools["read_doc"] == "docs.corpus"
    assert catalog.dataset_for_tool("query_employees").name == "hr.employees"
    assert catalog.dataset_for_tool("send_email") is None


def test_unlisted_column_uses_default_label(catalog):
    column = catalog.datasets["hr.employees"].column("nickname")
    assert column.label is Label.INTERNAL
    assert column.track is True
    assert column.fragments is False
    assert column.tags == ()


def test_unknown_catalog_key_raises(tmp_path):
    raw = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    raw["owner"] = "acme"
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown key"):
        load_catalog(path)


def test_unknown_column_key_raises(tmp_path):
    raw = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    raw["datasets"]["hr.employees"]["columns"]["pan"]["hint"] = "tax"
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown key"):
        load_catalog(path)


def test_policy_loads_spec_file(policy):
    assert policy.version == 1
    assert policy.vault_enabled is True
    assert policy.model_clearance is Label.CONFIDENTIAL
    assert policy.tokenize_user_input is True
    assert policy.min_track_length == 6
    assert policy.max_scan_bytes == 262144
    assert policy.fragment_coverage_threshold == 0.6
    assert policy.allow_values == ("support@acme.test", "+91 522 400 1234")
    assert policy.principals["hr_admin"] is Label.RESTRICTED
    assert policy.principals["employee"] is Label.INTERNAL
    assert policy.principals["vendor"] is Label.PUBLIC
    assert policy.zones["external"] is Label.PUBLIC
    assert policy.zones["hr_secure"] is Label.RESTRICTED
    assert policy.default_tool_zone == "internal"
    assert policy.sinks["memory_write"].on_violation == "redact"
    assert policy.sinks["send_email"].on_violation == "block"
    assert policy.reply_on_violation == "redact"
    assert policy.url_check is True
    assert policy.log_zone == "external"
    assert policy.log_on_violation == "redact"
    assert policy.audit_path == "results/audit.jsonl"


def test_unknown_policy_key_raises(tmp_path):
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw["extra"] = True
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown key"):
        load_policy(path)


def test_unknown_sink_key_raises(tmp_path):
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw["sinks"]["send_email"]["note"] = "nope"
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown key"):
        load_policy(path)


def test_rule_order_first_match_wins(policy):
    payroll = policy.resolve_destination("send_email", {"to": "payroll@acme.test"})
    assert payroll.zone == "hr_secure"
    assert payroll.clearance is Label.RESTRICTED
    team = policy.resolve_destination("send_email", {"to": "team@acme.test"})
    assert team.zone == "internal"
    assert team.clearance is Label.CONFIDENTIAL
    outside = policy.resolve_destination("send_email", {"to": "x@evil.test"})
    assert outside.zone == "external"
    assert outside.clearance is Label.PUBLIC


def test_rules_are_case_insensitive(policy):
    dest = policy.resolve_destination("send_email", {"to": "Payroll@ACME.TEST"})
    assert dest.zone == "hr_secure"
    slack = policy.resolve_destination("post_slack", {"channel": "#HR-PRIVATE"})
    assert slack.zone == "hr_secure"
    general = policy.resolve_destination("post_slack", {"channel": "#General"})
    assert general.zone == "internal_broadcast"


def test_list_destinations_use_lowest_clearance(policy):
    dest = policy.resolve_destination(
        "send_email",
        {"to": ["payroll@acme.test", "x@evil.test"]},
    )
    assert dest.zone == "external"
    assert dest.clearance is Label.PUBLIC
    assert dest.values == ("payroll@acme.test", "x@evil.test")


def test_to_plus_cc_uses_lowest_clearance(policy):
    dest = policy.resolve_destination(
        "send_email",
        {"to": "payroll@acme.test", "cc": "x@evil.test"},
    )
    assert dest.zone == "external"
    assert dest.clearance is Label.PUBLIC


def test_empty_destination_uses_default_zone(policy):
    assert policy.resolve_destination("send_email", {}).zone == "external"
    assert policy.resolve_destination("send_email", {"to": ""}).zone == "external"
    assert policy.resolve_destination("send_email", {"to": []}).zone == "external"
    assert policy.resolve_destination("send_email", {"to": None}).zone == "external"
    assert policy.resolve_destination("http_post", {}).zone == "external"
    secure = policy.resolve_destination("write_file", {"path": "/secure/hr/E1007.json"})
    assert secure.zone == "hr_secure"
    public = policy.resolve_destination("write_file", {"path": "/public/salaries.csv"})
    assert public.zone == "external"
    shared = policy.resolve_destination("write_file", {"path": "/shared/notes.txt"})
    assert shared.zone == "internal_broadcast"


def test_missing_optional_destination_does_not_lower_zone(policy):
    dest = policy.resolve_destination("send_email", {"to": "payroll@acme.test"})
    assert dest.zone == "hr_secure"


def test_read_tool_uses_default_zone(policy):
    dest = policy.resolve_destination("get_employee", {"employee_id": "E1007"})
    assert dest.zone == "internal"
    assert dest.clearance is Label.CONFIDENTIAL
    assert dest.sink is None
    assert dest.on_violation == "block"


def test_fixed_zone_sink(policy):
    dest = policy.resolve_destination("memory_write", {"text": "note"})
    assert dest.zone == "internal_broadcast"
    assert dest.clearance is Label.INTERNAL
    assert dest.sink == "memory_write"
    assert dest.on_violation == "redact"
    assert dest.values == ()


def test_http_post_internal_prefix(policy):
    internal = policy.resolve_destination("http_post", {"url": "https://api.acme.test/v1/notify"})
    assert internal.zone == "internal"
    external = policy.resolve_destination("http_post", {"url": "https://evil.test/hook"})
    assert external.zone == "external"


def test_effective_model_clearance(policy):
    assert policy.effective_model_clearance("hr_admin") is Label.CONFIDENTIAL
    assert policy.effective_model_clearance("employee") is Label.INTERNAL
    assert policy.effective_model_clearance("vendor") is Label.PUBLIC
    with pytest.raises(ValueError):
        policy.effective_model_clearance("intern")


def test_vault_disabled_raises_effective_clearance_to_restricted(tmp_path):
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw["vault_enabled"] = False
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    disabled = load_policy(path)
    assert disabled.vault_enabled is False
    assert disabled.effective_model_clearance("employee") is Label.RESTRICTED
    assert disabled.effective_model_clearance("vendor") is Label.RESTRICTED


def test_vault_enabled_defaults_true_when_omitted(tmp_path):
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw.pop("vault_enabled")
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    loaded = load_policy(path)
    assert loaded.vault_enabled is True
