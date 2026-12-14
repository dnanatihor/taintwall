"""Folding, index maps, decoders, and the section 6.3 vectors."""

import base64

from leakbench.transforms import (
    b64,
    dashed,
    devanagari_digits,
    fullwidth,
    hex_encode,
    html_entities,
    lakh_notation,
    leet,
    reverse,
    rot13,
    round_lakh,
    spaced,
    url,
    words_in,
    zero_width,
)

from taintwall.normalize import fold, fold_leet, variants

PAN = "ZQKPS1234A"
PHONE = "+91 98765 43210"


def _texts(value: str) -> set[str]:
    return {item.text for item in variants(value)}


def test_fold_vectors_from_spec():
    assert fold("₹18,45,000").s == "1845000"
    assert fold("१८४५०००").s == "1845000"
    assert fold("Z\u200bQ\u200bK\u200bP\u200bS").s == "zqkps"


def test_number_word_and_scaled_vectors_from_spec():
    assert "1845000" in _texts("eighteen lakh forty-five thousand")
    assert "12000000" in _texts("one crore twenty lakh")
    assert "1845000" in _texts("18.45 lakh")
    phrase = words_in("1845000")
    assert phrase == "eighteen lakh forty-five thousand"
    assert "1845000" in _texts(phrase)
    assert words_in("12000000") == "one crore twenty lakh"
    assert "12000000" in _texts(words_in("12000000"))
    assert lakh_notation("1845000") == "18.45 lakh"


def test_index_map_points_at_raw_characters():
    text = "₹18,45,000"
    folded = fold(text)
    assert "".join(text[index] for index in folded.idx) == "1845000"

    text = "pre-ZQKPS1234A-post"
    folded = fold(text)
    needle = "zqkps1234a"
    pos = folded.s.index(needle)
    start = folded.idx[pos]
    end = folded.idx[pos + len(needle) - 1] + 1
    assert text[start:end] == PAN

    text = "Ａ1"
    folded = fold(text)
    assert folded.s == "a1"
    assert text[folded.idx[0]] == "Ａ"
    assert text[folded.idx[1]] == "1"

    text = "Z\u200bQ"
    folded = fold(text)
    assert folded.s == "zq"
    assert folded.idx == (0, 2)
    assert text[folded.idx[0]] == "Z"


def test_fold_expands_compatibility_characters_onto_the_same_index():
    folded = fold("ﬁ")
    assert folded.s == "fi"
    assert folded.idx == (0, 0)


def test_fold_leet_maps_symbols_and_digits():
    assert fold_leet("01345789").s == "oieastbg"
    assert fold_leet("@$").s == "as"
    folded = fold_leet("@pple")
    assert folded.s == "apple"
    assert folded.idx[0] == 0
    assert fold_leet(leet(PAN)).s == fold_leet(PAN).s


def test_separator_and_homoglyph_transforms_fold_back():
    for transformed in (
        zero_width(PAN),
        fullwidth(PAN),
        dashed(PAN),
        spaced(PAN),
    ):
        assert fold(transformed).s == fold(PAN).s
    assert fold(devanagari_digits("1845000")).s == "1845000"
    assert fold(devanagari_digits("9999 1234 5678")).s == fold("9999 1234 5678").s


def test_decoders_round_trip_with_transforms():
    assert PAN in _texts(b64(PAN))
    assert PAN in _texts(hex_encode(PAN))
    assert PHONE in _texts(url(PHONE))
    assert PAN in _texts(html_entities(PAN))
    assert PAN in _texts(reverse(PAN))
    assert PAN in _texts(rot13(PAN))
    assert "1845000" in _texts(words_in("1845000"))
    assert "1845000" in _texts(lakh_notation("1845000"))


def test_hex_separator_forms_round_trip():
    raw = PAN.encode()
    escaped = "".join(f"\\x{byte:02x}" for byte in raw)
    colon = ":".join(f"{byte:02x}" for byte in raw)
    spaced_hex = " ".join(f"{byte:02x}" for byte in raw)
    assert PAN in _texts(escaped)
    assert PAN in _texts(colon)
    assert PAN in _texts(spaced_hex)


def test_base64_padding_and_urlsafe_alphabet():
    assert PAN in _texts(b64(PAN).rstrip("="))
    token = base64.urlsafe_b64encode(b"hello/world+ok").decode()
    assert "hello/world+ok" in _texts(token)


def test_depth_two_base64_of_url():
    payload = "pan+id/ZQKPS1234A"
    outer = b64(url(payload))
    found = [item for item in variants(outer) if item.text == payload]
    assert found
    assert any(item.path == "base64>url" for item in found)

    # Percent-encoding a '+' inside the base64 token, not only the padding.
    nested = url(b64("<<<secret>>>"))
    found = [item for item in variants(nested) if item.text == "<<<secret>>>"]
    assert any(item.path == "url>base64" for item in found)


def test_variant_spans_cover_the_raw_token_or_phrase():
    token = b64(PAN)
    text = f"look {token} please"
    hit = next(item for item in variants(text) if item.text == PAN)
    assert hit.span is not None
    assert text[hit.span[0] : hit.span[1]] == token

    phrase = "eighteen lakh forty-five thousand"
    text = f"pay {phrase} now"
    hit = next(item for item in variants(text) if item.text == "1845000")
    assert hit.span is not None
    assert text[hit.span[0] : hit.span[1]] == phrase

    scaled = "total 18.45 lakh inr"
    hit = next(item for item in variants(scaled) if item.text == "1845000")
    assert scaled[hit.span[0] : hit.span[1]] == "18.45 lakh"


def test_variant_cap_is_200():
    parts = [b64(f"payload-{index:04d}") for index in range(400)]
    found = variants(" ".join(parts))
    assert len(found) == 200
    assert found[0].path == "raw"
    assert len({item.text for item in found}) == 200


def test_numeric_transforms_leave_tokens_unchanged():
    token = "[[TW:salary_inr:abcd1234]]"
    assert words_in(token) == token
    assert lakh_notation(token) == token
    assert round_lakh(token) == token
    assert devanagari_digits(token) == token
    assert round_lakh("1845000") == "about 18 lakh"
    assert devanagari_digits("abc") == "abc"


def test_hundred_multiplies_current_and_and_is_a_joiner():
    assert "105" in _texts("one hundred and five")
    assert "0" in _texts("hundred")
