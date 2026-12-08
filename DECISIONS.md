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
