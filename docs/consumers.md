# Pin CheriAsm in another project

FreeHold and HoldFast pin the assembler and choose their instruction tables
separately. Updating the assembler leaves both tables unchanged.

## Dialect tables

[FreeHold](https://github.com/symbiogenesis/FreeHold) generates its table
from Sail. [HoldFast](https://github.com/symbiogenesis/HoldFast) uses a
separate revision for its compiler checks. CheriAsm ships a 933-row
[example table](../examples/dialect-table.json) from this
[FreeHold snapshot](https://github.com/symbiogenesis/FreeHold/blob/de67f5ac0fcf4daa7cd99696ee892c2ac9d9134e/tools/generated/dialect-table.json).
Its SHA-256 is `1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04`.

## Update and check the pin

HoldFast and FreeHold track only `tools/cheriasm-pin.json` for the engine.
The pin records the repository, a full Git commit ID and the SHA-256 of each
package file. To update or check it, run these commands from a trusted
CheriAsm checkout with Python 3.15 or later and Git. No package installation
is required.

```console
python scripts/sync.py <consumer-tools-directory> --revision <commit> --pin-only
python scripts/sync.py <consumer-tools-directory> --revision <commit> --pin-only --check
```

## Use a local cache

The consumer runners prepare an ignored `tools/cheriasm/` cache from the
commit's Git objects. They check a sibling CheriAsm clone first and fetch the
pinned commit from GitHub if necessary. Set `CHERIASM_REPO` to select a local
clone explicitly or `CHERIASM_OFFLINE=1` to prevent a remote fetch. A warm
cache is verified offline. When updating the pin, use a fresh worktree or
clear the old cache after reviewing any local changes.

## Prepare an offline bundle

Omit `--pin-only` to export or check a complete offline directory, including
the package. Both modes support commits from before the move to `src/`.
`cheriasm.pin.verify(tools)` checks membership and SHA-256 digests offline
and returns the revision.

For offline bundles and build receipts, `cheriasm.pin.verified_paths(tools)`
performs the same offline checks and returns the pin path followed by every
package path in filename order, including `py.typed` when present. Review and
include the consumer's generated table separately.
