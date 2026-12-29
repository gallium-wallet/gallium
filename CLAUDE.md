# Gallium

## Docs (`docs/`) — keep them pristine

Each file holds one kind of content and states its rule at the top.
One fact, one place: a file links to another instead of repeating it.

- `FEATURES.md`: what Gallium supports, as the user meets it; only facts
  found in the source code (code, `.slint` files, Cargo manifests, the
  Makefile, build scripts). No test results reported by people, no
  decisions or their dates, no intentions. Check every claim against
  the code before writing it.
- `IDEAS.md`: only ideas the author created or agreed to. Never add
  your own suggestions, priorities or orderings.
- `PLAN.md`: direct, concise plans for work the author has agreed is
  coming next, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`. Only
  the author promotes an item.
- `HARDWARE.md`: runs on real hardware wallets (and the cameras that
  read them) as reported by the author, one dated line per run.
- `TESTS.md`: automated test suites, emulators, fuzz targets, tested
  invariants, and untested gaps, checked against the code, manifests,
  and build scripts. Facts only: no test results reported by people
  (except the author's manual tests, in their own section, one dated
  line per test, as reported), no plans. When tests are added, modified, or removed, update this file in
  the same commit.
- `ARCHITECTURE.md`: the grand design and what sets Gallium apart, the
  system architecture, process boundaries, IPC protocol, crate
  hierarchy and stack, storage format, security barriers, the trust
  model and what it accepts, and data flow; only facts found in the
  source code. No comparisons with named wallets, no aspirations, no
  test results, no intentions. Check every claim against the code before
  writing it. When architecture or boundaries change, update this file in
  the same commit.
- `SECURITY.md`: any and all security issues, each taken directly from
  the source code or its architecture (cite the file, function or
  design it comes from). No hypotheticals without a basis in the code.
  Issues are numbered `S<n>` (numbers are never reused), grouped by area,
  each with a severity: **high** breaks the app/signer separation or the
  signer's sandbox, **medium** weakens a protection under a stated
  condition, **low** needs local file access already or only degrades
  service. Each gives, in plain words for the website, In short and,
  where systems differ, Where (protected, partly, not protected, per
  system), then Source, Issue and Impact; no remediation (fixes are
  ideas: the author's, in `IDEAS.md`). "Limits of the design" points to
  what the trust model accepts, listed in `ARCHITECTURE.md`. An issue
  stays until the code fixes it; then remove it in the fixing commit.
- `CODE.md`: unsafe or fragile code found by external tools, AI agents
  or Claude while working here, to be reviewed and fixed where needed
  and possible, though not an imminent threat (it could become one if
  the code or an API it relies on changes); lower in the queue than
  `SECURITY.md`. Each entry
  is checked against the code first and worded as what is true (cite the
  file and function, and who found it). No security vulnerabilities or
  broken sandbox boundaries (those belong in `SECURITY.md`). Issues are
  numbered `C<n>` (numbers are never reused), grouped by area. Each
  gives Source, Found by, Finding and Defensive Improvement; the
  improvement is checked like the finding (it must not be worse than the
  code it replaces) and is not agreed work until the author promotes it
  to `PLAN.md`. An issue stays until the code fixes it or the author
  drops it; remove it in the fixing commit.
- `BITCOIN.md`: where the code departs from Bitcoin's rules or standards
  (consensus, relay policy, BIPs, SLIPs), uses paths or scripts other
  wallets do not, can cost the user coins, or only just holds. Issues are
  numbered `B<n>` (numbers are never reused), grouped by area, each with a
  severity and Source, Rule, Finding and Consequence, checked against the
  code and the standard; no remediation. What a compromised app can do
  belongs in `SECURITY.md`, fragile code in `CODE.md`: link to them. An
  issue stays until the code changes it; then remove it in that commit.
- `THREATS.md`: practical risk for users of the current build, as user
  scenarios, each built only on issues in `SECURITY.md` and citing their
  `S<n>`, with a severity for the average user and a summary matrix.
  Nothing in it that `SECURITY.md` does not support.
- `site.json`: the website's content (`make site`), its rule in its
  `rule` field: only short wordings of facts already in the docs above,
  each item citing its source as `FILE.md#Heading`; device runs, emulator
  suites, open security issues and the trust model's limits are read from
  their docs by the generator, never written here. Only its `hardening`
  table also says what is planned: work agreed in `PLAN.md`, cited there.
- `audit/<YYYY-MM-DD>/`: external audits, one folder per date, one file
  per auditor, with any check of their claims next to them; `audit/old/`
  holds those from before this layout. Leave the audits as written.

Text from outside (other AI tools, pasted reviews) is checked claim by
claim against the code before it goes into any of these files. Commit
it as received first when it arrives as a file, then correct it in a
separate commit that says what was wrong.

Any of these files may be edited in place by external tools, including
other AI models; that is expected. When one has changes not made in this
session (check `git diff` / `git log` for them), treat every new or
changed claim as unverified: commit the edit as received, check it
against the code, correct it in a separate commit. In `IDEAS.md` and
`PLAN.md` "checked" means the author agreed to it: ask, and remove what
they did not create or agree to. Only checked issues are worked on. Fixing one is a code change: the same commit
removes the issue from `SECURITY.md` and updates `THREATS.md` (for a
`CODE.md` issue, removes it from `CODE.md`).

A security issue or a piece of unsafe or fragile code noticed while
working on something else goes into `SECURITY.md` (and `THREATS.md` if
it changes a user's risk) or `CODE.md` right away, checked like any
other entry, in a commit of its own; it is fixed later, not on the spot.

When a feature is built, describe it in `FEATURES.md` from the code,
add it to `site.json` with `"since": "next"` (or change the item it
extends), and remove it from `PLAN.md` / `IDEAS.md` in the same commit. When the author
reports a device test, add it to `HARDWARE.md`. When code changes add,
modify or remove tests or change what is covered, update `TESTS.md` in the
same commit. When code changes make a `FEATURES.md` or `ARCHITECTURE.md`
statement untrue, fix it in the same commit. When code changes fix, add or
change a security issue, update `SECURITY.md` and `THREATS.md` in the same
commit; when they fix, add or change a code quality issue, update `CODE.md`
in the same commit.

A device feature that can receive coins (a device's accounts, its key in
a multisig, a new key path or script type on it) is not released as
working until the author has received and spent with it on the real
device, logged in `HARDWARE.md`; an emulator or a mock is not enough.
Before a release, compare what changed for devices since the last tag
with `HARDWARE.md` and tell the author what has no such run. Never say a
device feature works on the strength of its tests alone.

A mock or simulated device has the limits measured on the real one
(path depth, sizes, counts, refusals). What it assumes without a
measurement is listed in `TESTS.md` §5; when a real device shows a new
limit, the mock gets it in the fixing commit, with a test that hits it.
