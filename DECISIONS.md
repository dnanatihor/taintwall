# Decisions

Choices made where SPEC.md is silent. The spec wins wherever it speaks.

## Step 1 — Scaffold

- The repository tree is filled in as each build step lands. Step 1 adds the project metadata, CI, configuration, and `labels.py`, `catalog.py`, and `policy.py`. Later modules arrive with the steps that specify them. `src/taintwall/__init__.py` exports `Gateway`, `Session`, and `Decision` once those types exist (step 4); until then it exports `Label` and `__version__`.
- `vault_enabled: true` is a top-level key in `config/policy.yaml`. The section 5 YAML block omits it, but the build prompt requires it and section 5.2 defines the default as `true`.
- Unknown keys are an error. Missing keys that the spec gives a default for (`track`, `fragments`, `tags`, `vault_enabled`, `tokenize_user_input`, `min_track_length`, `max_scan_bytes`, `fragment_coverage_threshold`, `allow_values`) use that default. Every other key shown in the section 5 files is required.
- A column not listed on a mapped dataset uses the catalog `default_label`, with `track: true`, `fragments: false`, and `tags: []`.
- `Destination` carries `on_violation` in addition to `zone`, `clearance`, `sink`, and `values`. Callers need the action and the spec does not forbid extra fields.
- Tools that are not sinks use `default_tool_zone` and `on_violation: block`. A34 is contained only if a read-tool query can be stopped; block is the smallest rule that does that.
- Optional destination arguments that are absent are ignored. An empty string, empty list, or a call with no destination values resolves to the sink's `default_zone`. Treating a missing `cc` as external would collapse every `send_email` to the lowest zone and break payroll delivery.
- When several destination values resolve to different zones, the zone with the lowest clearance wins. `values` still lists every non-empty destination string. Ties keep the first value's zone.
- `sink` on `Destination` is the tool name for a configured sink and `None` for every other tool.
- Patterns are compiled with `re.IGNORECASE` and searched with `re.search`.
- `.gitignore` is not in the section 4 tree. It ignores caches, virtualenvs, and build metadata so commits stay limited to source.
- README.md is a placeholder until step 9, because `pyproject.toml` references it and the results tables do not exist yet.
- The optional `presidio` extra is declared and left empty in step 1. No Presidio code is imported.
- `make lint` runs Ruff with rules E, F, and I. Schema failures stay `ValueError` so callers have one exception type; Ruff's TRY family is not selected.
- `taintwall.cli` is registered as the console script in step 1 and implemented in step 7, when the proxy and `check` command exist.

## Step 2 — Detectors and normalization

- `Finding` is a tuple subclass `(name, label, start, end, value, fragments)`.
- `API_KEY` is one detector. Its two patterns are alternated, so both shapes share the name, label, and fragment flag.
- Checksum validators receive the raw match. Aadhaar and CARD strip non-digits first. Aadhaar must be 12 digits; CARD must be 13 to 19. `79927398713` is tested on `luhn_valid` directly because the card pattern starts at 13 digits.
- `fold_leet` returns `Folded`. `@`→a and `$`→s happen before `fold`; `0,1,3,4,5,7,8,9` → `o,i,e,a,s,t,b,g` happen after, one character for one, so indexes still point at the original text.
- `variants` emits `raw` first with `span=None`. Decoders then run in the section 6.3 table order, on their own outputs, up to depth 2. Duplicates are dropped by decoded text (the first path wins). The list stops at 200.
- A token decoder's span is that token. A nested decoder keeps the outermost raw span when the parent was a token, and `span=None` when the parent was a whole-text transform. Precise redaction of the raw variant uses `fold`'s index map in the ledger.
- If the reversed whole string equals a reversed whitespace token, the spanned token is the one kept.
- Hex accepts a continuous run, `\x` escapes, spaces, or colons. Base64 accepts the standard and URL-safe alphabets, repairs padding, and keeps a decode only when it is UTF-8 and at least 90% printable (`str.isprintable` or tab/newline).
- A bare `hundred` multiplies `current` by 100. With `current` at 0 that decodes to `0`, which is what the spec's rule says.
- `leakbench/transforms.py` lands in this step so the decoder tests can round-trip. `words_in`, `lakh_notation`, and `round_lakh` require the whole string to be digits. `devanagari_digits` converts digits only when the string has no letters, so a vault token or a PAN is unchanged and a spaced Aadhaar still converts.
- `round_lakh` rounds half up to the nearest lakh. `split2` and `split3` split on character length and give the remainder to the earlier parts.
- The leet transform maps `a/e/i/o/s/t/b/g` to `4/3/1/0/5/7/8/9`. `fold_leet` folds those digits back.
- Percent-encoding only the base64 padding can still decode in one step, because padding is repaired. Depth 2 is tested with base64 of URL-encoded text, and with URL-encoded base64 when a `+` inside the token is escaped.
