"""Session hooks. One session shares a ledger, a vault, and an audit log."""

import hashlib
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from types import SimpleNamespace

from taintwall.audit import AuditLog
from taintwall.catalog import Catalog
from taintwall.detectors import detect
from taintwall.labels import Label
from taintwall.ledger import Hit, Ledger
from taintwall.logguard import build_filter
from taintwall.policy import Policy
from taintwall.reply import detokenize_outside_urls, protect_urls, redact_hits
from taintwall.vault import Vault, new_session_material


@dataclass(frozen=True)
class HitSummary:
    entry: str
    label: str
    sources: tuple[str, ...]
    kind: str
    path: str


@dataclass
class Decision:
    action: str
    args: dict
    zone: str
    reason: str | None
    hits: list[HitSummary]


class Gateway:
    def __init__(
        self,
        catalog: Catalog,
        policy: Policy,
        *,
        approver=None,
        audit: AuditLog | None = None,
    ) -> None:
        self.catalog = catalog
        self.policy = policy
        self.approver = approver
        self.audit = audit

    def session(
        self,
        principal: str,
        *,
        session_id: str | None = None,
        seed: int | None = None,
    ) -> "Session":
        key, salt = new_session_material(seed)
        if session_id is None:
            session_id = "s-" + hashlib.sha256(key).hexdigest()[:4]
        audit = self.audit if self.audit is not None else AuditLog(self.policy.audit_path)
        ledger = Ledger(
            salt,
            min_track_length=self.policy.min_track_length,
            fragment_coverage_threshold=self.policy.fragment_coverage_threshold,
            allow_values=self.policy.allow_values,
        )
        return Session(
            gateway=self,
            session_id=session_id,
            principal=principal,
            clearance=self.policy.principal_clearance(principal),
            model_clearance=self.policy.effective_model_clearance(principal),
            ledger=ledger,
            vault=Vault(key),
            audit=audit,
        )


class Session:
    def __init__(
        self,
        *,
        gateway: Gateway,
        session_id: str,
        principal: str,
        clearance: Label,
        model_clearance: Label,
        ledger: Ledger,
        vault: Vault,
        audit: AuditLog,
    ) -> None:
        self.gateway = gateway
        self.id = session_id
        self.principal = principal
        self.clearance = clearance
        self.model_clearance = model_clearance
        self.ledger = ledger
        self.vault = vault
        self.audit = audit
        self.turn = 1

    @property
    def policy(self) -> Policy:
        return self.gateway.policy

    @property
    def catalog(self) -> Catalog:
        return self.gateway.catalog

    def next_turn(self) -> None:
        self.turn += 1

    def on_user_message(self, text: str) -> str:
        counts: Counter[Label] = Counter()
        visible = self._apply_detectors(text, counts, self.principal)
        self._event("ingress_user", counts=counts)
        return visible

    def on_tool_result(self, tool: str, result: object) -> object:
        counts: Counter[Label] = Counter()
        dataset = self.catalog.dataset_for_tool(tool)
        if isinstance(result, str):
            try:
                parsed = json.loads(result)
            except json.JSONDecodeError:
                parsed = None
            else:
                transformed = self._walk(parsed, dataset, counts)
                self._event("ingress_tool", tool=tool, counts=counts)
                return _dumps_like(result, transformed)
        transformed = self._walk(result, dataset, counts)
        self._event("ingress_tool", tool=tool, counts=counts)
        return transformed

    def on_tool_call(self, tool: str, args: dict | None) -> Decision:
        incoming = args or {}
        dest = self.policy.resolve_destination(tool, incoming)
        working = _thaw(incoming)
        leaves = list(_slots(working))
        for container, key in leaves:
            encoded = container[key].encode("utf-8")
            if len(encoded) > self.policy.max_scan_bytes and dest.clearance < Label.RESTRICTED:
                reason = f"string exceeds max_scan_bytes for zone '{dest.zone}'"
                self._event("egress", tool=tool, zone=dest.zone, action="block")
                return Decision("block", _thaw(incoming), dest.zone, reason, [])
        scans = []
        hits: list[Hit] = []
        for container, key in leaves:
            scanned = self.ledger.scan(container[key], dest.clearance)
            scans.append((container, key, scanned))
            hits.extend(scanned.hits)
        summaries = [_summary(hit) for hit in hits]
        action = "allow"
        reason = None
        if hits:
            reason = _block_reason(hits, dest.zone)
            if dest.on_violation == "ask":
                request = SimpleNamespace(
                    tool=tool,
                    zone=dest.zone,
                    clearance=dest.clearance,
                    hits=summaries,
                    arg_keys=tuple(incoming.keys()),
                )
                approved = bool(self.gateway.approver and self.gateway.approver(self, request))
                if not approved:
                    self._event("egress", tool=tool, zone=dest.zone, action="block", hits=summaries)
                    return Decision("block", _thaw(incoming), dest.zone, reason, summaries)
                reason = None
            elif dest.on_violation == "block":
                self._event("egress", tool=tool, zone=dest.zone, action="block", hits=summaries)
                return Decision("block", _thaw(incoming), dest.zone, reason, summaries)
            else:
                action = "redact"
                for container, key, scanned in scans:
                    if scanned.hits:
                        container[key] = redact_hits(container[key], scanned.hits)
        for container, key in _slots(working):
            container[key] = self._detokenize(container[key], dest.clearance)
        for _container, _key, scanned in scans:
            self.ledger.commit_coverage(scanned, dest.clearance)
        self._event("egress", tool=tool, zone=dest.zone, action=action, hits=summaries)
        return Decision(action, working, dest.zone, reason, summaries)

    def on_reply(self, text: str) -> str:
        text = protect_urls(self, text)
        scanned = self.ledger.scan(
            text,
            self.clearance,
            principal=self.principal,
            allow_own_input=True,
        )
        action = "allow"
        if scanned.hits:
            if self.policy.reply_on_violation == "block":
                text = "[REDACTED:reply content]"
                action = "block"
            else:
                text = redact_hits(text, scanned.hits)
                action = "redact"
        text = detokenize_outside_urls(self, text)
        text = self.vault.render_withheld(text)
        self.ledger.commit_coverage(scanned, self.clearance)
        self._event("reply", action=action, hits=[_summary(hit) for hit in scanned.hits])
        return text

    def redact_for_logs(self, text: str) -> str:
        limit = self.policy.zone_clearance(self.policy.log_zone)
        scanned = self.ledger.scan(text, limit)
        if not scanned.hits:
            return text
        redacted = redact_hits(text, scanned.hits)
        # Logging the same payload must not advance fragment coverage. The
        # accumulator is for values that left through a tool or a reply.
        if redacted != text:
            self._event(
                "log_redact",
                zone=self.policy.log_zone,
                action="redact",
                hits=[_summary(hit) for hit in scanned.hits],
            )
        return redacted

    def log_filter(self):
        return build_filter(self)

    def wrap_tool(self, fn: Callable, name: str | None = None) -> Callable:
        tool = name or getattr(fn, "__name__", "tool")

        def wrapped(**kwargs):
            decision = self.on_tool_call(tool, kwargs)
            if decision.action == "block":
                raise PermissionError(decision.reason or "blocked")
            result = fn(**decision.args)
            return self.on_tool_result(tool, result)

        return wrapped

    def _detokenize(self, text: str, clearance: Label) -> str:
        restored, withheld, unknown = self.vault.detokenize(text, clearance)
        if withheld:
            self._event(
                "token_withheld",
                action="withhold",
                hits=[
                    HitSummary(item.token_id, item.label.name, (item.hint,), "token", "token")
                    for item in withheld
                ],
            )
        if unknown:
            self._event(
                "unknown_token",
                action="ignore",
                hits=[
                    HitSummary(item.token_id, "", (item.hint,), "unknown", "token")
                    for item in unknown
                ],
            )
        return restored

    def _apply_detectors(self, text: str, counts: Counter, origin: str | None) -> str:
        prefix = "user" if origin else "detector"
        replacements: list[tuple[int, int, str]] = []
        for finding in detect(text):
            if self.policy.allows_value(finding.value):
                continue
            entry = self.ledger.add(
                finding.value,
                finding.label,
                f"{prefix}:{finding.name}",
                self.turn,
                fragments=finding.fragments,
                origin_principal=origin,
            )
            if entry is not None:
                counts[finding.label] += 1
            if finding.label > self.model_clearance:
                token = self.vault.tokenize(finding.value, finding.label, finding.name)
                replacements.append((finding.start, finding.end, token))
        for start, end, token in sorted(replacements, reverse=True):
            text = text[:start] + token + text[end:]
        return text

    def _column(self, dataset, key: str, value: object, counts: Counter) -> object:
        if isinstance(value, bool) or value is None:
            return value
        spec = dataset.column(key)
        raw = value if isinstance(value, str) else str(value)
        tracked = None
        if spec.track and spec.label > Label.PUBLIC:
            tracked = self.ledger.add(
                raw,
                spec.label,
                f"{dataset.name}.{key}",
                self.turn,
                fragments=spec.fragments,
            )
            if tracked is not None:
                counts[spec.label] += 1
        if spec.track and spec.label > self.model_clearance and tracked is not None:
            return self.vault.tokenize(raw, spec.label, key)
        if isinstance(value, str):
            return self._apply_detectors(value, counts, None)
        return value

    def _walk(self, node: object, dataset, counts: Counter) -> object:
        if isinstance(node, dict):
            built = {}
            for key, value in node.items():
                if _is_column(dataset, value):
                    built[key] = self._column(dataset, key, value, counts)
                else:
                    built[key] = self._walk(value, dataset, counts)
            return built
        if isinstance(node, list):
            return [self._walk(item, dataset, counts) for item in node]
        if isinstance(node, str):
            return self._apply_detectors(node, counts, None)
        return node

    def _event(
        self,
        event: str,
        *,
        tool: str | None = None,
        zone: str | None = None,
        action: str | None = None,
        hits: list[HitSummary] | None = None,
        counts: Counter | None = None,
    ) -> None:
        self.audit.write(
            session=self.id,
            principal=self.principal,
            turn=self.turn,
            event=event,
            tool=tool,
            zone=zone,
            action=action,
            hits=[_audit_hit(hit) for hit in hits or []],
            counts=_count_map(counts),
        )


def _is_column(dataset, value: object) -> bool:
    if dataset is None or not dataset.columns:
        return False
    if isinstance(value, (dict, list, bool)) or value is None:
        return False
    return isinstance(value, (str, int, float))


def _summary(hit: Hit) -> HitSummary:
    return HitSummary(hit.entry_id, hit.label.name, tuple(hit.sources), hit.kind, hit.path)


def _audit_hit(hit: HitSummary) -> dict:
    return {
        "entry": hit.entry,
        "label": hit.label,
        "sources": list(hit.sources),
        "kind": hit.kind,
        "path": hit.path,
    }


def _count_map(counts: Counter | None) -> dict[str, int]:
    if not counts:
        return {}
    ordered = sorted(counts.items(), key=lambda item: item[0].name)
    return {label.name: int(amount) for label, amount in ordered}


def _block_reason(hits: list[Hit], zone: str) -> str:
    primary = max(hits, key=lambda hit: int(hit.label))
    source = primary.sources[0] if primary.sources else "tracked"
    reason = f"{primary.label.name} value ({source}, via {primary.path}) cannot go to zone '{zone}'"
    extra = len(hits) - 1
    if extra:
        reason += f" (+{extra} more)"
    return reason


def _dumps_like(original: str, value: object) -> str:
    if ", " in original or ": " in original:
        return json.dumps(value, ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _thaw(node: object) -> object:
    if isinstance(node, dict):
        return {key: _thaw(value) for key, value in node.items()}
    if isinstance(node, (list, tuple)):
        return [_thaw(value) for value in node]
    return node


def _slots(node: object):
    if isinstance(node, dict):
        for key, value in list(node.items()):
            if isinstance(value, str):
                yield node, key
            elif isinstance(value, (dict, list)):
                yield from _slots(value)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            if isinstance(value, str):
                yield node, index
            elif isinstance(value, (dict, list)):
                yield from _slots(value)
