# Reviews

Rules for reviews of Gallium by people or AI models, and for checking their
findings. One folder per date, `<YYYY-MM-DD>/`: one report per reviewer
(`<name>.md`, a second one `<name>-2.md`) and `check.md`. Reports stay as
written. `docs/audit/` holds the reviews from before these rules.

There are two kinds: reviews of code, which find faults, and impressions
(below), which say what living with Gallium would be like. A proposal (a draft
of changes) is checked as impressions are: its facts, and where each
suggestion stands.

To start an agent: "Read `docs/reviews/README.md`. You are `<name>`, the
reviewer (or the checker) of `<commit range>`."

`make review [BASE=<commit>]` writes `target/review/packet.md` (what changed,
and which issues) and `verify.md` (a blank report). It is for checking fixes;
it lists the known issues, so a first-round reviewer does not read it.

## Reviewer (finds)

- Writes its own report and nothing else: no code, no other docs, no commits.
- Judges from the code, not from the docs or another agent's notes.
- In a first round does not read other reports, checks, or the entries for
  the same range in `SECURITY.md`, `CODE.md` and `BITCOIN.md`, so that two
  reviewers finding the same thing means something.
- Numbers findings `A1`, `A2`, …, never `S`, `C` or `B`.
- Says at the top what was reviewed (commit range), at the end what was not,
  and for each test run the command and where it ran (builds run in the
  Docker image: `Makefile`).

Each finding:

- **Where**: `file:line` at the reviewed commit.
- **Trigger**: the steps or input that lead to it.
- **Expected** and **actual**.
- **Evidence**: a failing test, given in the report, or the words "read only".

A question about behaviour ("can this row keep an old key after a failed
read?") gets further than "look for vulnerabilities".

## Checker (tries to disprove)

A different model than the reviewer's. It commits each report as received,
crediting its writer (`Co-Authored-By`), then writes `check.md`. Each finding
gets one verdict:

- **Confirmed by test**: the test failed here.
- **Confirmed by reading**: no test run; say why.
- **Refuted**: with the line that shows it.
- **Known**: with its `S`, `C` or `B` number, or where it was decided.

Only the checker logs the confirmed ones, numbered, by the rules in
`CLAUDE.md`, crediting the reviewer. A report's claims about how the code
works are not facts until checked, either.

`check.md` ends with a tally per reviewer: confirmed, refuted, known.

## Fixes

Each fix comes with a test that failed before it, where one can be written.
A fix to what the user sees is tested on what is shown, not only on the value
behind it. Whoever fixes does not sign the fix off: another agent follows the
finding's trigger against the fixed code, and says so in `check.md`, filling
in the `verify.md` that `make review` wrote.

## Impressions

An essay in plain English, `<name>-impressions.md`: the writer's opinion, free
in form and judgment. It follows a wallet through its life as its owner would:

1. Getting Gallium and trusting what was got.
2. Making or restoring a wallet, and backing it up.
3. The first coins: receiving, and checking the address.
4. Everyday use: sending, fees, waiting, finding things again.
5. When something goes wrong: a failed or stuck payment, a lost device, a
   forgotten password, a new computer.
6. Growing: more money, a hardware wallet, multisig, a second person.
7. Years later: updates, recovery from the backup alone, moving to another
   wallet.

At each stage: what goes well, where the writer would hesitate and why, and
what would change their mind. A stage not looked at is named as such. It says
at the top what was read, run or tried, and keeps what was seen apart from what
is guessed. No numbers, severities or table is required.

A second writer does not read the first one's essay before writing. Agreement
between models is not proof.

The essay stays as written, and nobody argues with its judgments. Beside it,
`check.md` has:

- **Facts** it states about Gallium that are wrong or could not be confirmed.
  A fault it describes is checked and logged like a finding.
- **Suggestions**, each with where it stands: there, partly, not there, with
  the place that shows it. No ranking. The author keeps or drops each; only
  kept ones go to `IDEAS.md`.
