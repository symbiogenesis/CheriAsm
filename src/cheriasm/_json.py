# SPDX-License-Identifier: Apache-2.0
"""Decode dialect tables and package pins without discarding duplicate keys."""

import json
import operator
from functools import partial
from pathlib import Path
from typing import Never, cast

from . import _objects

type Value = dict[str, Value] | list[Value] | str | int | float | None
type Pair = tuple[str, Value]

_contains = operator.contains


def _invalid(message: str) -> Never:
    raise ValueError(message)


def load(path: Path, *, duplicate_error: str | None = None) -> Value:
    unique = partial(_objects.Unique, duplicate_error)
    return cast(Value, json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique))
