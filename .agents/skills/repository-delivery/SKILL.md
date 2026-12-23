---
name: repository-delivery
description: Commit and push authored packages to the authorized repository without triggering CI or force-pushing; update the registry. Coordinator use.
---

# Repository delivery

## Inputs
- Authored package directory; registry; `standards/delivery.md`.

## Procedure
1. Verify the remote (`git remote -v`) is the authorized repository and its visibility (`gh repo view --json visibility`).
2. Verify there are no active workflows (`.github/workflows/` absent locally and remotely).
3. Inspect staged content (`git diff --cached --stat`, scan for secrets, private URLs, real identifiers, binaries).
4. Commit with a message naming the package(s) and stating "not compiled, tests not run".
5. Push to `main` without `--force`. If rejected (protection/policy), record BLOCKED with the reason and continue other work.
6. Record the resulting commit SHA and tree URL in `registry/packages.json`; set status PUSHED_UNVERIFIED, validation NOT_RUN. Then run `python3 -I tools/update_registry.py`; it only counts files and tests and rewrites the README tables.

## Outputs
- Commit SHA, URL, registry update.

## Stop conditions
- Remote identity mismatch, unexpected visibility, branch protection rejection, or secrets in staged content.
