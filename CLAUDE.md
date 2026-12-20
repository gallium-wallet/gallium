# Gallium

## Docs (`docs/`) — keep them pristine

Each file holds one kind of content and states its rule at the top:

- `FEATURES.md`: only facts found in the source code (code, `.slint`
  files, Cargo manifests, the Makefile, build scripts). No test results
  reported by people, no decisions or their dates, no intentions. Check
  every claim against the code before writing it.
- `IDEAS.md`: only ideas the author created or agreed to. Never add
  your own suggestions, priorities or orderings.
- `PLAN.md`: direct, concise plans for work the author has agreed is
  coming next, taken from `IDEAS.md`. Only the author promotes an item.
- `TESTED.md`: real-device runs as reported by the author, one dated
  line per run.
- `SECURITY.md`: any and all security issues, each taken directly from
  the source code or its architecture (cite the file, function or
  design it comes from). No hypotheticals without a basis in the code.
  An issue stays until the code fixes it; then remove it in the fixing
  commit.
- `THREATS.md`: practical risk for users of the current build, each
  threat built only on issues in `SECURITY.md` (cite them); it changes
  whenever `SECURITY.md` does.
- `ANALYSIS-*.md`, `POST-ANALYSIS-*.md`: dated external audits; leave
  them as written.

When a feature is built, describe it in `FEATURES.md` from the code and
remove it from `PLAN.md` / `IDEAS.md` in the same commit. When the author
reports a device test, add it to `TESTED.md`. When code changes make a
`FEATURES.md` statement untrue, fix it in the same commit.
