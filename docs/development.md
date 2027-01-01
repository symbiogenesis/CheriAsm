# Contributing to CheriAsm

Follow the repository's `AGENTS.md` for every change. Use a separate
Git worktree even when working alone. Keep local `main` for integration
and leave pushes and hosted CI to the user.

## GitFanout

Run [GitFanout](https://github.com/symbiogenesis/GitFanout) with Git 2.53 or
newer and Python 3.15 or newer. The commands below install only the locked
`fanout` group in a temporary environment, leaving the project's `.venv`
untouched. Run `worktree list` once per pin and platform to populate uv's
cache. After that, add `--offline` after `uv run` for offline worktree commands.

### Create a worktree

From clean local `main`, preview the worker path, branch and base.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree create docs --base HEAD --dry-run --json
```

The preview reserves nothing. Use its full `base` commit for `<base>` and
the absolute `path` from creation for `<worker-path>`. Verify the assignment
before editing.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree create docs --base <base> --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree verify "<worker-path>" --base <base> --exact --json
```

If the first run needs an unpublished GitFanout commit, see
[Use a local GitFanout clone](#use-a-local-gitfanout-clone).

### Work in the new checkout

Run `uv sync --locked` in the new checkout to install CheriAsm in editable
mode with the development tools. Make your changes there and run the
[checks](#development-checks) relevant to your changes. Review
`git status --short` and `git diff -- <path>`, stage only your files by
path, and commit each logical change separately.

### Integrate from main

Prepare the [HoldFast test prerequisites](holdfast.md#prerequisites) for the integration check.
Stop using the worker checkout. Back on clean `main`, choose a fresh batch
name. `complete` merges the commits, runs the project tests in a separate
environment and retires the worker and branch on success. Use
`--host-worktree` for a locked checkout or one its owner will keep.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout complete docs-update --worktree "<worker-path>" --check uv run --locked --isolated --python 3.15.3 python -B -X dev -W error scripts/test_hosted.py --holdfast-root ../HoldFast --all
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout status docs-update --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
```

### Resume an interrupted batch

If completion stops, inspect the journal, resolve conflicts or failed checks
and commit repairs on `main`. With Git 2.56 or newer, you can use
`git add --resolved -- <paths>` to stage reviewed conflict resolutions.
On earlier supported versions, use `git add -- <paths>`. Resume with the
same batch name and check.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout finish docs-update --check uv run --locked --isolated --python 3.15.3 python -B -X dev -W error scripts/test_hosted.py --holdfast-root ../HoldFast --all
```

Check `status` and `worktree list` again to confirm validation and cleanup.

### Use a local GitFanout clone

If the pinned commit exists only in a trusted local GitFanout clone, use
that clone for the first run. In PowerShell or Bash, replace
`file:///absolute/path/to/GitFanout` with the clone's absolute file URI
(such as `file:///C:/source/GitFanout`). Run from the CheriAsm checkout root.

```console
git -c 'url.file:///absolute/path/to/GitFanout.insteadOf=https://github.com/symbiogenesis/GitFanout.git' -c 'alias.uv=!uv' uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
```

The alias and URL rewrite apply to this invocation only. The lock keeps the
GitHub URL and full commit. uv may still need network access for build tools.

### Update GitFanout

To update GitFanout, replace the full commit ID in the `fanout` group in
[pyproject.toml](../pyproject.toml), run `uv lock` and review [uv.lock](../uv.lock).
For an unpublished commit, use the same `git -c` options shown above before
`uv lock`. Run `uv lock --check` and the worktree preview, then commit both
files together.

## Development checks

Use the [pinned HoldFast checkout and native tools](holdfast.md#prerequisites)
to run the tests. Run these commands from CheriAsm with HoldFast next
to it. From a worker in `.worktrees/`, use `../../../HoldFast`.
The development tools in [`uv.lock`](../uv.lock) add no runtime dependencies.

```console
uv lock --check
uv run --locked ruff format --check
uv run --locked ruff check
uv run --locked ty check
uv run --locked --python 3.15.3 python -B -X dev -W error scripts/test_hosted.py --holdfast-root ../HoldFast --all
```

Ruff checks annotations, imports, API usage and common correctness issues.
Run `uv run --locked ruff format` to apply formatting. All ty rules are errors.
Both tools use the minimum Python version from [`pyproject.toml`](../pyproject.toml).

The last command checks the generated bindings and runs the hosted API
and tooling tests, the span client and the native manifest with proof replay
and mutation testing. See [testing with HoldFast](holdfast.md#run-the-tests) for smaller
checks and [binding generation](holdfast.md#regenerate-or-compare-the-bindings)
to update generated files. Run the [pure proof and native comparison](holdfast.md#compare-native-packing)
when changing the encoder, and [qualify both downstream tables](qualification.md)
when updating HoldFast.

## License checks

In the Git checkout, `REUSE.toml` assigns copyright and the Apache license.
`licensing.toml` defines the opening comment for each source format, the
reasons for exceptions, and the expected digest of the license text.
Keep [LICENSE](../LICENSE) identical to `LICENSES/Apache-2.0.txt`.

[MarkGuard](https://github.com/symbiogenesis/MarkGuard) is a development
dependency pinned to a full Git commit in [pyproject.toml](../pyproject.toml)
and [uv.lock](../uv.lock). `uv sync --locked` fetches that commit from GitHub.
To update it, change the commit in the `dev` group, run `uv lock`, review
both files and rerun the checks.

The test suite runs the first check below in a Git checkout. For the optional
audit, put FSFE `reuse` 6.3.0 with `charset-normalizer` on `PATH`.

```console
uv run --locked markguard check
uv run --locked markguard audit
```

After `uv build --no-sources`, run
`uv run --locked markguard verify-distribution <wheel> <sdist>` with
the paths under `dist/`. Both archives must preserve LICENSE and NOTICE
and omit the development tool.
