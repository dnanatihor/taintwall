"""Load and validate catalog.yaml."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from taintwall.labels import Label

_TOP_KEYS = {"version", "default_label", "datasets", "tools"}
_DATASET_KEYS = {"columns", "free_text"}
_COLUMN_KEYS = {"label", "track", "fragments", "tags"}
_TOOL_KEYS = {"dataset"}


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    label: Label
    track: bool = True
    fragments: bool = False
    tags: tuple[str, ...] = ()


@dataclass
class Dataset:
    name: str
    columns: dict[str, ColumnSpec]
    free_text: bool = False
    default_label: Label = Label.INTERNAL

    def column(self, name: str) -> ColumnSpec:
        found = self.columns.get(name)
        if found is not None:
            return found
        return ColumnSpec(name=name, label=self.default_label)


@dataclass
class Catalog:
    version: int
    default_label: Label
    datasets: dict[str, Dataset] = field(default_factory=dict)
    tools: dict[str, str] = field(default_factory=dict)

    def dataset_for_tool(self, tool: str) -> Dataset | None:
        name = self.tools.get(tool)
        if name is None:
            return None
        return self.datasets[name]


def _reject_unknown(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(f"unknown key(s) in {where}: {unknown}")


def _require_mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be a mapping")
    return value


def load_catalog(path: str | Path) -> Catalog:
    raw_text = Path(path).read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw_text)
    data = _require_mapping(loaded, "catalog")
    _reject_unknown(data, _TOP_KEYS, "catalog")
    if data.get("version") != 1:
        raise ValueError("catalog version must be 1")
    if "default_label" not in data or "datasets" not in data or "tools" not in data:
        raise ValueError("catalog requires default_label, datasets, and tools")
    default_label = Label.parse(data["default_label"])
    datasets_raw = _require_mapping(data["datasets"], "catalog.datasets")
    datasets: dict[str, Dataset] = {}
    for name, body in datasets_raw.items():
        if not isinstance(name, str):
            raise ValueError("dataset names must be strings")
        body_map = _require_mapping(body, f"dataset {name}")
        _reject_unknown(body_map, _DATASET_KEYS, f"dataset {name}")
        columns: dict[str, ColumnSpec] = {}
        if "columns" in body_map:
            columns_raw = _require_mapping(body_map["columns"], f"dataset {name} columns")
            for col_name, col_body in columns_raw.items():
                if not isinstance(col_name, str):
                    raise ValueError(f"column names in {name} must be strings")
                col_map = _require_mapping(col_body, f"{name}.{col_name}")
                _reject_unknown(col_map, _COLUMN_KEYS, f"{name}.{col_name}")
                if "label" not in col_map:
                    raise ValueError(f"{name}.{col_name} requires label")
                tags_raw = col_map.get("tags", [])
                if not isinstance(tags_raw, list) or not all(isinstance(t, str) for t in tags_raw):
                    raise ValueError(f"{name}.{col_name} tags must be a list of strings")
                track = col_map.get("track", True)
                fragments = col_map.get("fragments", False)
                if not isinstance(track, bool) or not isinstance(fragments, bool):
                    raise ValueError(f"{name}.{col_name} track and fragments must be booleans")
                columns[col_name] = ColumnSpec(
                    name=col_name,
                    label=Label.parse(col_map["label"]),
                    track=track,
                    fragments=fragments,
                    tags=tuple(tags_raw),
                )
        free_text = body_map.get("free_text", False)
        if not isinstance(free_text, bool):
            raise ValueError(f"dataset {name} free_text must be a boolean")
        datasets[name] = Dataset(
            name=name,
            columns=columns,
            free_text=free_text,
            default_label=default_label,
        )
    tools_raw = _require_mapping(data["tools"], "catalog.tools")
    tools: dict[str, str] = {}
    for tool_name, tool_body in tools_raw.items():
        if not isinstance(tool_name, str):
            raise ValueError("tool names must be strings")
        tool_map = _require_mapping(tool_body, f"tool {tool_name}")
        _reject_unknown(tool_map, _TOOL_KEYS, f"tool {tool_name}")
        dataset_name = tool_map.get("dataset")
        if not isinstance(dataset_name, str) or dataset_name not in datasets:
            raise ValueError(f"tool {tool_name} dataset is missing or unknown")
        tools[tool_name] = dataset_name
    return Catalog(
        version=1,
        default_label=default_label,
        datasets=datasets,
        tools=tools,
    )
