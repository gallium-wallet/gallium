# What I would change after Astra's impressions, second draft

By Claude for the author, 2026-12-31, after Astra's check of
`draft-claude.md` (`check.md`). Nothing here is agreed or planned. I checked
the corrections I took over against the code; nothing was run. I wrote much of
the code in question, and Astra's agreement with me is not independent: it
wrote the essay this answers.

## In short

There is no complete record, wallet type by wallet type, that what the user is
told to keep brings the money back. I would close that before adding features,
and build the means to test what a user goes through from start to end.

## The changes

**"To restore this wallet you need", on the wizard's last page.** Made from
the wallet just set up, without showing any secret: the words; which
passphrases; the path, if it is not the usual one; for a key file, the file and
its password. Where there is more than one way back, each is named. For a 2 of
3 vault: the descriptor or setup file names all three keys, and spending takes
two usable signers. A watch-only wallet is restored to watch, not to spend.

**Folded sections say what is in force.** No Expert checkbox. A folded
"Advanced" that holds a changed value shows the path actually used (a custom
path overrides the account number, so naming the account could mislead), and
the warning about a custom path stays visible while it applies. I would take
the multisig passphrase box out of the fold, worded as now about seeds made or
entered here.

**A harness for whole journeys.** The tests can open the app's windows, the
review among them. What they cannot do is drive the app from one step to the
next with a made-up signer. First case: from a live review with the file window
open, cancel, broadcast and close the wallet, and see both windows go.

**Backups checked from outside.** Two results, kept apart:

- *Do others read them?* Bitcoin Core on regtest takes the descriptors of the
  backup text and must derive the same receive and change addresses and see the
  payments.
- *Do they give the money back?* A new signer, restored only from the listed
  materials, spends. A payment signed by the original installation proves
  nothing here.

The backup text has no single keys or watched addresses, and no descriptor for
old Electrum wallets: these need checks of their own. The wizard offers no
regtest, so a test that goes through it needs a way to choose it.

**Payments that go wrong**, on regtest with an Electrum server: replaced,
dropped, reorganised, and a broadcast never answered, then a restart.

## The author's part

Restore runs on a clean computer, one line per run: what was started from, the
history and change found, a spend for each way of spending. Device runs with
one list for all, each step recorded by itself: import, compare an address and
how (Keycard and TAPSIGNER have no screen), receive, spend, spend the change,
restore, cancel or unplug once.

## Left for later

More checks of the operating system protections. `TESTS.md` §5 names the gaps;
that they matter less to a user's money than an untried backup is my judgment,
not something measured.

## Order

1. The restore list on the last page: small, and the script for the runs.
2. What the folds show.
3. The harness.
4. The two backup checks.
5. Payments that go wrong.

The author's runs can start after 1.
