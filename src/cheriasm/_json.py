# SPDX-License-Identifier: Apache-2.0
"""Decode dialect tables and package pins without discarding duplicate keys."""

import json
from pathlib import Path
from typing import cast

type Value = dict[str, Value] | list[Value] | str | int | float | None


def load(path: Path, *, duplicate_error: str | None = None) -> Value:
    def unique(pairs: list[tuple[str, Value]]) -> dict[str, Value]:
        result: dict[str, Value] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(duplicate_error or f"duplicate key {key!r}")
            result[key] = value
        return result

    return cast(Value, json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique))
