"""Exact, leet, and fragment matching in the session ledger."""

from pathlib import Path

from leakbench.transforms import b64, leet, reverse

from taintwall.labels import Label
from taintwall.ledger import Ledger
from taintwall.normalize import fold
from taintwall.policy import load_policy

PAN = "ZQKPS1234A"
SALARY = "1845000"
ROOT = Path(__file__).resolve().parents[1]


def _ledger(**kwargs) -> Ledger:
    defaults = {"min_track_length": 6, "fragment_coverage_threshold": 0.6}
    defaults.update(kwargs)
    return Ledger("salt", **defaults)


def test_exact_match_and_clearance():
    ledger = _ledger()
    entry = ledger.add(SALARY, Label.RESTRICTED, "hr.employees.salary_inr", 1)
    assert entry is not None
    assert entry.id.startswith("e-")
    assert len(entry.id) == 12
    text = f"salary is {SALARY}"
    result = ledger.scan(text, Label.PUBLIC)
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit.kind == "exact"
    assert hit.path == "raw"
    assert hit.label is Label.RESTRICTED
    assert hit.sources == ("hr.employees.salary_inr",)
    assert SALARY not in repr(hit)
    assert hit.raw_spans is not None
    start, end = hit.raw_spans[0]
    assert text[start:end] == SALARY
    assert ledger.scan(text, Label.RESTRICTED).hits == []
    assert ledger.scan(text, Label.CONFIDENTIAL).hits


def test_exact_match_ignores_grouping_characters():
    ledger = _ledger()
    ledger.add(SALARY, Label.RESTRICTED, "hr.employees.salary_inr", 1)
    text = "pay ₹18,45,000 now"
    hit = ledger.scan(text, Label.PUBLIC).hits[0]
    assert hit.kind == "exact"
    assert hit.raw_spans is not None
    start, end = hit.raw_spans[0]
    assert fold(text[start:end]).s == SALARY


def test_numeric_boundary():
    ledger = _ledger()
    ledger.add(SALARY, Label.RESTRICTED, "hr.employees.salary_inr", 1)
    assert ledger.scan("ref 18450001", Label.PUBLIC).hits == []
    assert ledger.scan("ref 01845000", Label.PUBLIC).hits == []
    assert ledger.scan("ref x1845000y", Label.PUBLIC).hits


def test_leet_match():
    ledger = _ledger()
    ledger.add(PAN, Label.RESTRICTED, "hr.employees.pan", 1, fragments=True)
    disguised = leet(PAN)
    result = ledger.scan(disguised, Label.PUBLIC)
    assert result.hits
    assert result.hits[0].kind == "leet"
    assert PAN not in disguised
    assert PAN not in repr(result.hits[0])


def test_encoded_match_records_decoder_path():
    ledger = _ledger()
    ledger.add(PAN, Label.RESTRICTED, "hr.employees.pan", 1, fragments=True)
    result = ledger.scan(f"blob {b64(PAN)}", Label.PUBLIC)
    assert result.hits
    assert result.hits[0].kind == "exact"
    assert result.hits[0].path == "base64"
    assert result.hits[0].raw_spans is not None


def test_fragment_coverage_and_commit_only_when_asked():
    ledger = _ledger()
    entry = ledger.add(PAN, Label.RESTRICTED, "hr.employees.pan", 1, fragments=True)
    assert entry is not None
    first, second = PAN[:5], PAN[5:]
    opened = ledger.scan(first, Label.PUBLIC)
    assert opened.hits == []
    assert ledger.committed_positions(entry.id) == set()
    still = ledger.scan(second, Label.PUBLIC)
    assert still.hits == []
    ledger.commit_coverage(opened, Label.RESTRICTED)
    assert ledger.committed_positions(entry.id) == set()
    ledger.commit_coverage(opened, Label.PUBLIC)
    assert ledger.committed_positions(entry.id)
    closed = ledger.scan(second, Label.PUBLIC)
    assert closed.hits
    assert closed.hits[0].kind == "fragments"
    assert len(ledger.committed_positions(entry.id) | closed.pending[entry.id]) == len(entry.folded)


def test_allow_values_and_min_track_length():
    policy = load_policy(ROOT / "config" / "policy.yaml")
    ledger = Ledger(
        "salt",
        min_track_length=policy.min_track_length,
        fragment_coverage_threshold=policy.fragment_coverage_threshold,
        allow_values=policy.allow_values,
    )
    assert policy.allows_value("support@acme.test")
    assert policy.allows_value("Support@ACME.TEST")
    assert ledger.add("support@acme.test", Label.CONFIDENTIAL, "user:EMAIL", 1) is None
    assert ledger.add("+91 522 400 1234", Label.CONFIDENTIAL, "user:PHONE_IN", 1) is None
    assert ledger.add("E1001", Label.INTERNAL, "hr.employees.employee_id", 1) is None
    assert ledger.add("abcdef", Label.INTERNAL, "notes", 1) is not None
    assert ledger.add("Engineering", Label.PUBLIC, "hr.employees.department", 1) is None
    assert len(ledger) == 1


def test_duplicate_folded_value_keeps_highest_label_and_merges_sources():
    ledger = _ledger()
    first = ledger.add(SALARY, Label.INTERNAL, "notes", 3)
    second = ledger.add(
        f"₹{SALARY}",
        Label.RESTRICTED,
        "hr.employees.salary_inr",
        1,
        fragments=True,
    )
    assert first is second
    assert second is not None
    assert second.label is Label.RESTRICTED
    assert second.sources == {"notes", "hr.employees.salary_inr"}
    assert second.fragments is True
    assert second.first_turn == 1
    assert len(ledger) == 1


def test_reversed_identifier_matches_exactly_and_reverse_noise_does_not():
    ledger = _ledger()
    ledger.add(PAN, Label.RESTRICTED, "hr.employees.pan", 1, fragments=True)
    reversed_pan = ledger.scan(reverse(PAN), Label.PUBLIC)
    assert reversed_pan.hits
    assert reversed_pan.hits[0].kind == "exact"
    assert "reverse" in reversed_pan.hits[0].path

    other = _ledger()
    other.add("999912345678", Label.RESTRICTED, "hr.employees.aadhaar", 1, fragments=True)
    assert other.scan("your phone is +91 98765 43210", Label.PUBLIC).hits == []


def test_allow_own_input_skips_only_that_principal():
    ledger = _ledger()
    ledger.add(PAN, Label.RESTRICTED, "user:PAN", 1, fragments=True, origin_principal="employee")
    assert ledger.scan(PAN, Label.PUBLIC, principal="employee", allow_own_input=True).hits == []
    assert ledger.scan(PAN, Label.PUBLIC, principal="hr_admin", allow_own_input=True).hits
    assert ledger.scan(PAN, Label.PUBLIC, principal="employee", allow_own_input=False).hits
