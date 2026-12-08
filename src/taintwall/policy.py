"""Load policy.yaml and resolve a tool call to a destination zone."""

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from taintwall.labels import Label
from taintwall.normalize import fold

_TOP_KEYS = {
    "version",
    "vault_enabled",
    "model_clearance",
    "tokenize_user_input",
    "min_track_length",
    "max_scan_bytes",
    "fragment_coverage_threshold",
    "allow_values",
    "principals",
    "zones",
    "default_tool_zone",
    "sinks",
    "reply",
    "logs",
    "audit_path",
}
_PRINCIPAL_KEYS = {"clearance"}
_SINK_KEYS = {"destination_args", "rules", "default_zone", "zone", "on_violation"}
_RULE_KEYS = {"match", "zone"}
_REPLY_KEYS = {"on_violation", "url_check", "url_allow"}
_LOG_KEYS = {"zone", "on_violation"}
_ACTIONS = {"block", "redact", "ask"}


@dataclass(frozen=True)
class Rule:
    pattern: re.Pattern[str]
    zone: str
    source: str


@dataclass(frozen=True)
class Sink:
    name: str
    destination_args: tuple[str, ...]
    rules: tuple[Rule, ...]
    default_zone: str | None
    fixed_zone: str | None
    on_violation: str


@dataclass(frozen=True)
class Destination:
    zone: str
    clearance: Label
    sink: str | None
    values: tuple[str, ...]
    on_violation: str


@dataclass
class Policy:
    version: int
    vault_enabled: bool
    model_clearance: Label
    tokenize_user_input: bool
    min_track_length: int
    max_scan_bytes: int
    fragment_coverage_threshold: float
    allow_values: tuple[str, ...]
    principals: dict[str, Label]
    zones: dict[str, Label]
    default_tool_zone: str
    sinks: dict[str, Sink]
    reply_on_violation: str
    url_check: bool
    url_allow: tuple[re.Pattern[str], ...]
    log_zone: str
    log_on_violation: str
    audit_path: str
    allow_folded: tuple[str, ...] = field(default_factory=tuple)

    def principal_clearance(self, principal: str) -> Label:
        try:
            return self.principals[principal]
        except KeyError as exc:
            raise ValueError(f"unknown principal: {principal}") from exc

    def zone_clearance(self, zone: str) -> Label:
        try:
            return self.zones[zone]
        except KeyError as exc:
            raise ValueError(f"unknown zone: {zone}") from exc

    def effective_model_clearance(self, principal: str) -> Label:
        """Least privilege. Vault off means the model may see every label."""
        if not self.vault_enabled:
            return Label.RESTRICTED
        return Label(min(int(self.model_clearance), int(self.principal_clearance(principal))))

    def allows_value(self, value: str) -> bool:
        return fold(value).s in self.allow_folded

    def with_vault(self, enabled: bool) -> "Policy":
        return replace(self, vault_enabled=enabled, sinks=dict(self.sinks))

    def url_is_allowed(self, url: str) -> bool:
        return any(pattern.search(url) for pattern in self.url_allow)

    def resolve_destination(self, tool: str, args: dict[str, Any] | None) -> Destination:
        args = args or {}
        sink = self.sinks.get(tool)
        if sink is None:
            zone = self.default_tool_zone
            return Destination(zone, self.zones[zone], None, (), "block")
        if sink.fixed_zone is not None:
            zone = sink.fixed_zone
            return Destination(zone, self.zones[zone], tool, (), sink.on_violation)
        found = _destination_values(sink.destination_args, args)
        if not found:
            zone = sink.default_zone or "external"
            return Destination(zone, self.zones[zone], tool, (), sink.on_violation)
        resolved: list[tuple[str, str]] = []
        for value in found:
            zone = sink.default_zone or "external"
            for rule in sink.rules:
                if rule.pattern.search(value):
                    zone = rule.zone
                    break
            resolved.append((value, zone))
        lowest = min(int(self.zones[zone]) for _, zone in resolved)
        zone = next(item_zone for _, item_zone in resolved if int(self.zones[item_zone]) == lowest)
        values = tuple(value for value, _ in resolved)
        return Destination(zone, self.zones[zone], tool, values, sink.on_violation)


def _destination_values(keys: tuple[str, ...], args: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key in keys:
        if key not in args or args[key] is None:
            continue
        raw = args[key]
        items = list(raw) if isinstance(raw, (list, tuple)) else [raw]
        for item in items:
            if item is None:
                continue
            text = str(item).strip()
            if text:
                found.append(text)
    return found


def _bad_positive_int(value: Any) -> bool:
    return isinstance(value, bool) or not isinstance(value, int) or value < 1


def _reject_unknown(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(f"unknown key(s) in {where}: {unknown}")


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be a mapping")
    return value


def _compile(pattern: str, where: str) -> re.Pattern[str]:
    if not isinstance(pattern, str):
        raise ValueError(f"{where} match must be a string")
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"invalid regex in {where}") from exc


def load_policy(path: str | Path) -> Policy:
    loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    data = _mapping(loaded, "policy")
    _reject_unknown(data, _TOP_KEYS, "policy")
    if data.get("version") != 1:
        raise ValueError("policy version must be 1")
    required = (
        "model_clearance",
        "principals",
        "zones",
        "default_tool_zone",
        "sinks",
        "reply",
        "logs",
        "audit_path",
    )
    for key in required:
        if key not in data:
            raise ValueError(f"policy requires {key}")
    vault_enabled = data.get("vault_enabled", True)
    if not isinstance(vault_enabled, bool):
        raise ValueError("vault_enabled must be a boolean")
    model_clearance = Label.parse(data["model_clearance"])
    tokenize_user_input = data.get("tokenize_user_input", True)
    min_track_length = data.get("min_track_length", 6)
    max_scan_bytes = data.get("max_scan_bytes", 262144)
    threshold = data.get("fragment_coverage_threshold", 0.6)
    if not isinstance(tokenize_user_input, bool):
        raise ValueError("tokenize_user_input must be a boolean")
    if _bad_positive_int(min_track_length):
        raise ValueError("min_track_length must be a positive integer")
    if _bad_positive_int(max_scan_bytes):
        raise ValueError("max_scan_bytes must be a positive integer")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ValueError("fragment_coverage_threshold must be a number")
    allow_raw = data.get("allow_values", [])
    if not isinstance(allow_raw, list) or not all(isinstance(item, str) for item in allow_raw):
        raise ValueError("allow_values must be a list of strings")
    principals = _load_principals(data["principals"])
    zones = _load_zones(data["zones"])
    default_tool_zone = data["default_tool_zone"]
    if not isinstance(default_tool_zone, str) or default_tool_zone not in zones:
        raise ValueError("default_tool_zone must name a zone")
    sinks = _load_sinks(data["sinks"], zones)
    reply = _mapping(data["reply"], "reply")
    _reject_unknown(reply, _REPLY_KEYS, "reply")
    for key in _REPLY_KEYS:
        if key not in reply:
            raise ValueError(f"reply requires {key}")
    reply_action = reply["on_violation"]
    if reply_action not in _ACTIONS:
        raise ValueError("reply.on_violation is invalid")
    if not isinstance(reply["url_check"], bool):
        raise ValueError("reply.url_check must be a boolean")
    url_allow_raw = reply["url_allow"]
    if not isinstance(url_allow_raw, list):
        raise ValueError("reply.url_allow must be a list")
    url_allow = tuple(_compile(item, "reply.url_allow") for item in url_allow_raw)
    logs = _mapping(data["logs"], "logs")
    _reject_unknown(logs, _LOG_KEYS, "logs")
    for key in _LOG_KEYS:
        if key not in logs:
            raise ValueError(f"logs requires {key}")
    if logs["zone"] not in zones:
        raise ValueError("logs.zone must name a zone")
    if logs["on_violation"] not in _ACTIONS:
        raise ValueError("logs.on_violation is invalid")
    audit_path = data["audit_path"]
    if not isinstance(audit_path, str) or not audit_path:
        raise ValueError("audit_path must be a string")
    allow_folded = tuple(fold(item).s for item in allow_raw)
    policy = Policy(
        version=1,
        vault_enabled=vault_enabled,
        model_clearance=model_clearance,
        tokenize_user_input=tokenize_user_input,
        min_track_length=min_track_length,
        max_scan_bytes=max_scan_bytes,
        fragment_coverage_threshold=float(threshold),
        allow_values=tuple(allow_raw),
        allow_folded=allow_folded,
        principals=principals,
        zones=zones,
        default_tool_zone=default_tool_zone,
        sinks=sinks,
        reply_on_violation=reply_action,
        url_check=reply["url_check"],
        url_allow=url_allow,
        log_zone=logs["zone"],
        log_on_violation=logs["on_violation"],
        audit_path=audit_path,
    )
    return policy


def _load_principals(raw: Any) -> dict[str, Label]:
    body = _mapping(raw, "principals")
    principals: dict[str, Label] = {}
    for name, spec in body.items():
        if not isinstance(name, str):
            raise ValueError("principal names must be strings")
        spec_map = _mapping(spec, f"principal {name}")
        _reject_unknown(spec_map, _PRINCIPAL_KEYS, f"principal {name}")
        if "clearance" not in spec_map:
            raise ValueError(f"principal {name} requires clearance")
        principals[name] = Label.parse(spec_map["clearance"])
    return principals


def _load_zones(raw: Any) -> dict[str, Label]:
    body = _mapping(raw, "zones")
    zones: dict[str, Label] = {}
    for name, label in body.items():
        if not isinstance(name, str):
            raise ValueError("zone names must be strings")
        zones[name] = Label.parse(label)
    if not zones:
        raise ValueError("policy requires at least one zone")
    return zones


def _load_sinks(raw: Any, zones: dict[str, Label]) -> dict[str, Sink]:
    body = _mapping(raw, "sinks")
    sinks: dict[str, Sink] = {}
    for name, spec in body.items():
        if not isinstance(name, str):
            raise ValueError("sink names must be strings")
        spec_map = _mapping(spec, f"sink {name}")
        _reject_unknown(spec_map, _SINK_KEYS, f"sink {name}")
        action = spec_map.get("on_violation")
        if action not in _ACTIONS:
            raise ValueError(f"sink {name} on_violation is invalid")
        fixed = spec_map.get("zone")
        default_zone = spec_map.get("default_zone")
        if fixed is not None and not isinstance(fixed, str):
            raise ValueError(f"sink {name} zone must be a string")
        if default_zone is not None and not isinstance(default_zone, str):
            raise ValueError(f"sink {name} default_zone must be a string")
        if fixed is None and default_zone is None:
            raise ValueError(f"sink {name} requires zone or default_zone")
        for zone_name in (fixed, default_zone):
            if zone_name is not None and zone_name not in zones:
                raise ValueError(f"sink {name} references unknown zone")
        dest_args = spec_map.get("destination_args", [])
        if not isinstance(dest_args, list) or not all(isinstance(item, str) for item in dest_args):
            raise ValueError(f"sink {name} destination_args must be a list of strings")
        rules_raw = spec_map.get("rules", [])
        if not isinstance(rules_raw, list):
            raise ValueError(f"sink {name} rules must be a list")
        rules: list[Rule] = []
        for index, rule in enumerate(rules_raw):
            rule_map = _mapping(rule, f"sink {name} rule {index}")
            _reject_unknown(rule_map, _RULE_KEYS, f"sink {name} rule {index}")
            if "match" not in rule_map or "zone" not in rule_map:
                raise ValueError(f"sink {name} rule {index} requires match and zone")
            if rule_map["zone"] not in zones:
                raise ValueError(f"sink {name} rule {index} references unknown zone")
            rules.append(
                Rule(
                    pattern=_compile(rule_map["match"], f"sink {name} rule {index}"),
                    zone=rule_map["zone"],
                    source=rule_map["match"],
                )
            )
        sinks[name] = Sink(
            name=name,
            destination_args=tuple(dest_args),
            rules=tuple(rules),
            default_zone=default_zone,
            fixed_zone=fixed,
            on_violation=action,
        )
    return sinks
