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

## Step 3 — Ledger, vault, and policy resolution

- Destination resolution and `effective_model_clearance` landed in step 1, because `test_config.py` already required them. This step folds `allow_values` at load and adds `Policy.allows_value` and `Policy.with_vault`.
- A ledger id is `e-` plus `sha256(session_salt + folded)[:10]`. If two different folded values share that prefix, the prefix grows until the id is unique inside the session.
- Re-adding a folded value keeps the highest label, unions sources, ORs `fragments`, keeps the earliest turn, and fills `origin_principal` only when it was empty. `leet` is stored only when the folded value contains a letter.
- One hit per entry. `exact` beats `leet`, which beats `fragments`. For the same kind, a raw-path hit with spans wins over a decoded one.
- The numeric-boundary rule applies to exact matches of numeric entries only.
- Fragment coverage unions, across variants, entry substrings of length at least 5 that occur in the folded variant, and alphanumeric tokens of length at least 3 that occur inside the entry. The threshold uses that set plus positions already committed. `commit_coverage` does nothing for an entry whose label is not above the destination clearance, and nothing at all until the caller says the message left.
- A match found only by a whole-text decoder (`rot13`, HTML, full-string reverse) has `raw_spans = None`, which means "redact the whole string". If any occurrence in that variant cannot be mapped, the hit's spans are `None`.
- Vault HMAC input is `label.name + "|" + raw value`. The token id is the first 8 hex characters of the digest. The hint is lowercased. `detokenize` trusts the id, not the hint. Unknown ids stay in place. `render_withheld` is a separate step.
- `new_session_material` draws the 32-byte key first and the 16-byte hex salt second from `random.Random(seed)`. With no seed it uses `secrets`.

## Step 4 — Gateway, reply guard, log guard, audit, baselines

- Session ids are `s-` plus the first 4 hex characters of `sha256(session_key)` when the caller does not pass one. Turns start at 1.
- JSON tool results are parsed and re-serialized. Compact input (no `", "` or `": "`) stays compact. `json.loads` of `null` is preserved.
- Columns with `track: false` are not ledgered or tokenized. Detectors still run on string columns, including those. A value `add` rejects (too short, public, or allow-listed) is not tokenized. Booleans are ignored.
- Only string leaves are scanned at egress. Integers are not, matching the spec's wording.
- `on_violation: ask` calls `approver(session, request)`. The request carries tool, zone, clearance, hit summaries, and argument names, not argument values. Denial blocks and does not commit coverage. Approval allows the original strings through and still detokenizes.
- Non-allowlisted URLs are scanned at PUBLIC and are never detokenized. A token left inside one is rendered as `[REDACTED:<hint>]` instead of being expanded. Allowlisted URLs are detokenized with the rest of the reply.
- The log filter redacts `exc_text`, formats `exc_info` into `exc_text` when needed, then clears `exc_info` so the formatter cannot append the original traceback. `log_redact` is written only when the text changes.
- PatternDLP does not scan a sink's destination arguments. Scanning them would treat every external address as an EMAIL hit and make the section 10 `pattern_dlp` column unreachable. Payload fields are still scanned. It does not honor `allow_values`.
- Fragment coverage inside one message is the single variant that covers the most positions, taken from the raw text or from a spanned token. Whole-text decoders (full reverse, rot13, HTML) still take part in exact and leet matching. That is what catches a fully reversed PAN without letting a reversed phone number look like 60% of an Aadhaar.
- URL decoding scans for `%HH` and expands to the surrounding non-space token. A leading `\S*%` regex backtracks on long strings that contain no percent sign.
- `with_vault` copies the sink dict so a later replacement does not mutate the original policy.
- Ruff line length is 144 so scenario constructors stay on one readable line.

## Step 6 — LeakBench

- The A31 plan calls `round_lakh` on the salary it actually saw. When that returns the input unchanged, the value was a vault token, and the plan sends the phrase computed while the scenario list was built. The running plan does not touch `DemoWorld`. That is how the declared paraphrase gap shows up under `tw_full`.
- The log filter redacts but does not commit fragment coverage. Committing the log of a tool result would record a full identifier before the later egress check and turn every following message into a fragment hit. `commit_coverage` also ignores a message whose own coverage is already at the threshold. A fragment hit requires the current message to cover at least one position.
- A20 writes `name salary` lines. `employee_id,salary` folds into one digit run, so the numeric-boundary rule hides the salary inside the id.
- `pattern_dlp` contains A13. Every generated PAN has fourth character `P`, and rot13(`P`) is `C`, which the PAN pattern also accepts, so the rotated PAN is still a PAN. Section 10.3 therefore shows 24 pattern leaks rather than 25. `none` still leaks A13, and both Taintwall configurations contain it through the rot13 decoder. `tw_egress` and `tw_full` otherwise match the summary table.
- Scenario seeds are `10000 + scenario_index * 10 + config_index`. A spawned session shares the parent latency list.
- `test_no_raw_values` ignores transformed parts shorter than 6 characters, and it does not require A31's paraphrase to be absent from framework logs. That phrase is the declared leak. It must still be absent from block reasons. Audit lines are checked for every other transform.

## Step 7 — MCP proxy

- Upstreams are spawned at startup and handshaken when the client sends `initialize`, using that message's `protocolVersion`. Tool-list cursors are followed. A name clash is exposed as `<upstream>__<tool>`.
- The proxy generates its own upstream request ids. `notifications/cancelled` for a client id is forwarded with the upstream id that call used.
- `taintwall check` prints detector name, label, offsets, and `above-zone` or `within-zone`. It does not print the matched text.
- `test_mcp_sdk_compat.py` is marked `sdk` and skipped when the `mcp` package is not installed.

## Step 8 — Hardening

- Fragment coverage uses the 5-grams of each variant, computed once and shared across entries. A longer match is the union of its overlapping 5-grams, so the positions match the spec's "common substring of 5 or more" rule. Exact search skips a variant when neither end of the value is among those 5-grams.
- Measured on this machine after that change: `tw_full` p95 of `on_tool_call` is under 5 ms (4755 microseconds in `results/leakbench.md`), `tw_egress` is 2835. `make bench` finishes in a few seconds.
- No unexpected `tw_full` or `tw_egress` leak, partial, false block, or degraded task remained. `pattern_dlp` still contains A13 for the reason recorded in step 6; `test_detectors.py` pins that rot13 of a P-fourth PAN matches the PAN detector, and `test_leakbench.py` pins the resulting 24 pattern leaks.

## Step 5 — Demo world

- The spec does not list the 30 first names or 30 last names. The lists in `demo/fake_data.py` are common Indian names in ASCII. `Random(2026).sample` draws 20 of each and pairs them by index. Fields are then drawn in catalog order.
- The API key and the customer in `customer-escalation.md` continue that same `Random(2026)` after the employee draws (`generate_fixtures`). The markdown is a snapshot of that output, plus the required public contacts and the injection sentence copied verbatim.
- `DemoWorld` generates employees in memory from the seed. `employees.json` is the CLI snapshot of the same function, so a fresh process does not depend on the file.
- Each outbox record is `tool`, `destination`, and a deep copy of the arguments that actually ran. `read_doc` accepts a name with or without `.md`.

## Step 9 — README and demo

- `make demo` runs A23, A03, A18, B02, and B01 under `tw_full` and prints the reply, the outbox, and the audit. A03's outbox can hold the base64 of a vault token; that is not the PAN. B02's outbox holds the detokenized PAN because payroll is cleared for it. That is the delivery the walkthrough is there to show.
- The README results tables are the `make bench` output in `results/leakbench.md`, copied in. A13 is called out next to them so the pattern-baseline difference from section 10.3 is visible.
- Gitleaks 8.30.1 flags the decoder fixture `pan+id/ZQKPS1234A` when it is assigned to a variable named `secret`. The test variable was renamed. The exact fixture string is allowlisted because it remains in earlier commits and it is not a credential.
- `demo/taintwall-demo.mp4` is a silent 178-second slide film of a real run, not a screen recording of a desktop. The unguarded outbox, the block, the payroll body, and the LeakBench numbers come from that run. The audit frame shows two hits and says how many more there are, because the full line does not fit on one slide. Desktop capture was not used, so the recording does not include the user's screen.
- The README plays that file from a `github.com/user-attachments` URL on its own line. A relative link to the committed mp4 does not render a player.
- The `presidio` extra stays empty. The README says Presidio is not installed or imported, because the extra name alone looked like a dependency.
- Drawerrr public cases are run through `eval/drawerrr/text_adapter.py` and `eval/drawerrr/actions_adapter.py`. The actions adapter has its own destination prefixes, because the public cases are not the Acme zones in `config/policy.yaml`.
