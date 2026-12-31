# What I would change after Astra's impressions

A draft by Claude for the author, 2026-12-31. Nothing here is agreed or
planned. It answers `docs/audit/2026-12-31/astra-impressions.md`. I read that
essay and parts of `FEATURES.md`, `TESTS.md`, `HARDWARE.md` and
`wizards.slint`; I ran and tried nothing for it. I wrote much of the code it
judges, so weigh my agreement and disagreement with that in mind.

## In short

I agree with Astra's verdict. What stands between "a spending balance" and
"my savings" is not another feature: it is that nobody has yet shown, wallet
type by wallet type, that the backup alone brings the money back. I would
spend the next release or two on that, and on being able to test what a user
goes through from start to end.

## Making and restoring a wallet

**I would not add an Expert or "Show advanced options" checkbox.** The wizard
already folds the account number and derivation path under "Advanced: account
number and derivation path", and a multisig's choices under "Advanced
options". A second switch over those would give every page two states to test
and explain.

Astra's first rule, that hiding a control must not quietly change the result,
is worth applying to the folds we have. Unticking them resets nothing. The last
page of a new wallet shows the full path, but the page itself no longer says
that account 3 is chosen. I would have a folded section that holds a changed
value say so, as in "Advanced: account 3".

I would also look at the multisig page's passphrase box, which sits under
"Advanced options". A passphrase decides whether a backup is complete, so I
would show it without unfolding anything.

**I would end the wizard with "To restore this wallet you need".** A short
list made from the wallet just set up: the words; the passphrase, if one was
used; the path, if it is not the usual one; the descriptor, for a multisig;
the key file and its password, if the seed is in one. Some of this is said
today, spread over notes.

## Getting the money back

This is where I would start. There are two halves.

**By hand, which only you can do.** For each wallet type, with test coins:
make it, receive, put the installation aside, restore on a clean computer from
the paper and files alone, and spend. Where another wallet reads the format,
restore there too. One line per run, like the hardware runs.

**By machine.** A target that runs Bitcoin Core on regtest in Docker, gives it
the descriptors from Gallium's backup text, and checks that Core derives the
same addresses, sees the coins, and accepts a payment Gallium signed. It tests
the backup against a program that shares none of our code. It would not replace
the runs by hand.

## Everyday use and when things go wrong

The same regtest setup, with an Electrum server added, could play what is hard
to meet on purpose: a payment replaced or dropped, a reorganisation, and above
all a broadcast whose answer never came, followed by a restart. I would do
this after the backup work.

C40 and C41 were both faults of a journey, not of a calculation: a retry that
kept an old key, an explanation never shown. The thing I would build here is a
test harness that drives the whole app against a made-up signer. Today the
tests can open a window and check it, or call one function, but C38 went
without a test because they cannot open a review. With the harness, each
important step could be tried as success, cancel, retry and device swapped,
checking what is on screen.

## Hardware wallets

Agreed, and most of the rule exists: a device feature is not released as
working without a real run. Ledger, Coldcard, Coldcard Q, Keycard Shell,
Keycard and TAPSIGNER have none. I would give each run the same short list, so
that "works" always means the same: import, compare an address, receive, spend,
spend the change, restore, and once cancel or unplug halfway.

## What I would leave for later

More checks of the operating system protections. They matter, and AppArmor,
SELinux and Linux screen readers have gaps in `TESTS.md`, but a user is more
likely to lose money to an incomplete backup than to any of them.

## The order I would take

1. The restore runs by hand, and the device runs as the devices are at hand.
2. "To restore this wallet you need".
3. The harness for whole journeys.
4. Backup text checked against Bitcoin Core.
5. The two small changes to the advanced sections.
6. Payments that go wrong, on regtest.
