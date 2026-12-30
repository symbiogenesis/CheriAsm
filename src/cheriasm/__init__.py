# SPDX-License-Identifier: Apache-2.0
"""Table-driven CHERI-RISC-V assembly and fixed-address ELF64 images."""

import sys

if sys.version_info < (3, 15):  # noqa: UP036 - Offline source exports bypass package metadata.
    raise ImportError("CheriAsm requires Python 3.15 or later")
