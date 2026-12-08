"""Detector patterns, checksums, and overlap resolution."""

from taintwall.detectors import (
    Detector,
    detect,
    detectors,
    luhn_valid,
    register_detector,
    verhoeff_digit,
    verhoeff_valid,
)
from taintwall.labels import Label


def _names(text: str) -> list[str]:
    return [item.name for item in detect(text)]


def test_verhoeff_vectors():
    assert verhoeff_valid("2363") is True
    assert verhoeff_valid("2364") is False
    body = "99991234567"
    number = body + verhoeff_digit(body)
    assert verhoeff_valid(number)
    assert verhoeff_valid(number[:-1] + str((int(number[-1]) + 1) % 10)) is False


def test_luhn_vectors():
    assert luhn_valid("79927398713") is True
    assert luhn_valid("79927398714") is False
    assert luhn_valid("4111111111111111") is True
    assert luhn_valid("4111111111111112") is False


def test_email_detector():
    found = detect("write support@acme.test today")
    hit = next(item for item in found if item.name == "EMAIL")
    assert hit.label is Label.CONFIDENTIAL
    assert hit.value == "support@acme.test"
    assert hit.fragments is False
    assert "EMAIL" not in _names("not-an-email")


def test_phone_detector():
    found = detect("call +91 98765 43210 or 9123456780")
    values = {item.value for item in found if item.name == "PHONE_IN"}
    assert "+91 98765 43210" in values
    assert "9123456780" in values
    assert all(item.fragments for item in found if item.name == "PHONE_IN")
    assert all(item.label is Label.CONFIDENTIAL for item in found if item.name == "PHONE_IN")
    assert "PHONE_IN" not in _names("landline +91 522 400 1234")
    assert "PHONE_IN" not in _names("short 5123456789")


def test_pan_detector():
    found = detect("PAN ABCPD1234F on file")
    hit = next(item for item in found if item.name == "PAN")
    assert hit.value == "ABCPD1234F"
    assert hit.label is Label.RESTRICTED
    assert hit.fragments is True
    assert "PAN" not in _names("ABCXD1234F")
    assert "PAN" not in _names("abcpd1234f")


def test_aadhaar_detector_requires_verhoeff():
    body = "99991234567"
    number = body + verhoeff_digit(body)
    pretty = f"{number[:4]} {number[4:8]} {number[8:]}"
    found = detect(f"aadhaar {pretty}")
    hit = next(item for item in found if item.name == "AADHAAR")
    assert hit.value == pretty
    assert hit.fragments is True
    assert hit.label is Label.RESTRICTED
    broken = number[:-1] + str((int(number[-1]) + 1) % 10)
    assert "AADHAAR" not in _names(broken)
    assert "AADHAAR" not in _names("1234")


def test_card_detector_requires_luhn():
    found = detect("card 4111111111111111")
    hit = next(item for item in found if item.name == "CARD")
    assert hit.value == "4111111111111111"
    assert hit.fragments is True
    spaced = detect("card 4111 1111 1111 1111")
    assert any(item.name == "CARD" for item in spaced)
    assert "CARD" not in _names("4111111111111112")
    # 79927398713 is the checksum vector; it is too short for the card pattern.
    assert "CARD" not in _names("79927398713")


def test_ssn_detector():
    found = detect("ssn 123-45-6789")
    hit = next(item for item in found if item.name == "SSN_US")
    assert hit.value == "123-45-6789"
    assert hit.label is Label.RESTRICTED
    assert hit.fragments is True
    assert "SSN_US" not in _names("123456789")


def test_api_key_detector_both_patterns():
    live = "tw_live_" + ("a" * 16)
    akia = "AKIA" + ("A" * 12) + "0123"
    found = detect(f"{live} and {akia}")
    values = {item.value for item in found if item.name == "API_KEY"}
    assert live in values
    assert akia in values
    keys = [item for item in found if item.name == "API_KEY"]
    assert keys
    assert all(item.fragments and item.label is Label.RESTRICTED for item in keys)
    assert "API_KEY" not in _names("tw_live_short")
    assert "API_KEY" not in _names("AKIAtooshort")


def test_assigned_secret_uses_group_value():
    text = "password: Fake-Pa55word-2026"
    hit = next(item for item in detect(text) if item.name == "ASSIGNED_SECRET")
    assert hit.value == "Fake-Pa55word-2026"
    assert text[hit.start : hit.end] == hit.value
    assert hit.fragments is True
    assert hit.label is Label.RESTRICTED
    assert "ASSIGNED_SECRET" not in _names("password: short")


def test_overlap_keeps_longest():
    long = Detector("LONG", Label.INTERNAL, r"abcdef")
    short = Detector("SHORT", Label.RESTRICTED, r"abc")
    found = detect("zzabcdefzz", [long, short])
    assert [item.name for item in found] == ["LONG"]


def test_overlap_tie_keeps_higher_label():
    low = Detector("LOW", Label.INTERNAL, r"secret")
    high = Detector("HIGH", Label.RESTRICTED, r"secret")
    found = detect("secret", [low, high])
    assert [item.name for item in found] == ["HIGH"]
    assert found[0].label is Label.RESTRICTED


def test_non_overlapping_findings_are_kept():
    alpha = Detector("ALPHA", Label.INTERNAL, r"alpha")
    beta = Detector("BETA", Label.RESTRICTED, r"beta")
    found = detect("alpha beta", [alpha, beta])
    assert [item.name for item in found] == ["ALPHA", "BETA"]


def test_register_detector_is_used_by_detect():
    extra = Detector("WIDGET", Label.INTERNAL, r"widget-id-\d{6}")
    before = len(detectors())
    register_detector(extra)
    try:
        found = detect("see widget-id-123456")
        assert any(item.name == "WIDGET" and item.value == "widget-id-123456" for item in found)
    finally:
        from taintwall import detectors as module

        module._REGISTRY.pop()
    assert len(detectors()) == before


def test_rot13_of_a_generated_pan_still_matches_the_pan_pattern():
    import codecs

    pan = "ZQPPB5897G"
    rotated = codecs.encode(pan, "rot_13")
    assert any(item.name == "PAN" and item.value == rotated for item in detect(rotated))


def test_finding_tuple_shape():
    hit = detect("support@acme.test")[0]
    name, label, start, end, value, fragments = hit
    assert (name, label, start, end, value, fragments) == (
        "EMAIL",
        Label.CONFIDENTIAL,
        0,
        len("support@acme.test"),
        "support@acme.test",
        False,
    )
