"""Session tokens: stable inside a session, useless outside it."""

from taintwall.labels import Label
from taintwall.vault import Vault, new_session_material

VALUE = "1845000"


def test_same_value_same_token_within_a_session():
    key, _salt = new_session_material(2026)
    vault = Vault(key)
    first = vault.tokenize(VALUE, Label.RESTRICTED, "Salary_INR")
    second = vault.tokenize(VALUE, Label.RESTRICTED, "salary_inr")
    assert first == second
    assert first.startswith("[[TW:salary_inr:")
    assert first.endswith("]]")
    assert len(first.split(":")[-1].rstrip("]")) == 8


def test_other_session_mints_a_different_token():
    left, _ = new_session_material(1)
    right, _ = new_session_material(2)
    assert left != right
    assert Vault(left).tokenize(VALUE, Label.RESTRICTED, "salary_inr") != Vault(right).tokenize(
        VALUE,
        Label.RESTRICTED,
        "salary_inr",
    )
    again, salt = new_session_material(1)
    assert again == left
    assert salt == new_session_material(1)[1]


def test_detokenize_respects_clearance_and_lenient_brackets():
    vault = Vault(b"k" * 32)
    low = vault.tokenize("desk-note", Label.INTERNAL, "note")
    high = vault.tokenize(VALUE, Label.RESTRICTED, "salary_inr")
    mixed = f"see {low} and {high}"
    restored, withheld, unknown = vault.detokenize(mixed, Label.RESTRICTED)
    assert restored == f"see desk-note and {VALUE}"
    assert withheld == ()
    assert unknown == ()

    hidden, withheld, unknown = vault.detokenize(mixed, Label.INTERNAL)
    assert "desk-note" in hidden
    assert VALUE not in hidden
    assert high in hidden
    assert len(withheld) == 1
    assert withheld[0].hint == "salary_inr"
    assert withheld[0].label is Label.RESTRICTED
    assert VALUE not in repr(withheld[0])
    assert unknown == ()

    bare = high[2:-2]
    one_bracket = high[1:-1]
    assert vault.detokenize(bare, Label.RESTRICTED)[0] == VALUE
    assert vault.detokenize(one_bracket, Label.RESTRICTED)[0] == VALUE
    assert vault.render_withheld(hidden) == "see desk-note and [REDACTED:salary_inr]"


def test_unknown_and_forged_tokens_stay_unchanged():
    vault = Vault(b"k" * 32)
    real = vault.tokenize(VALUE, Label.RESTRICTED, "salary_inr")
    forged = "[[TW:pan:deadbeef]]"
    other = Vault(b"x" * 32)
    foreign = other.tokenize(VALUE, Label.RESTRICTED, "salary_inr")
    text, _withheld, unknown = vault.detokenize(f"{forged} {foreign}", Label.RESTRICTED)
    assert forged in text
    assert foreign in text
    assert VALUE not in text
    assert {item.token_id for item in unknown} == {"deadbeef", foreign.split(":")[-1][:8]}
    assert real not in text
