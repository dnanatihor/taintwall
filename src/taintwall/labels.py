"""Sensitivity labels. Higher means more sensitive."""

from enum import IntEnum


class Label(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def parse(cls, value: "str | int | Label") -> "Label":
        if isinstance(value, cls):
            return value
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise TypeError(f"cannot parse label from {type(value).__name__}")
        if isinstance(value, int):
            try:
                return cls(value)
            except ValueError as exc:
                raise ValueError(f"unknown label number: {value}") from exc
        key = value.strip().upper()
        try:
            return cls[key]
        except KeyError as exc:
            raise ValueError(f"unknown label: {key}") from exc
