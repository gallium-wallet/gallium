# Gallium — Features

A lightweight, security-focused Bitcoin wallet: Electrum-protocol backend,
clear display of where funds move, first-class coin control and
*compartments* that keep coins from mixing. Rust and Slint, built entirely
in Docker for macOS, Linux and Windows. Version 1.0.0 (in `Cargo.toml`),
GPL-3.0-only.

**Rule for this file: it states only facts found in the source code**
(code, `.slint` files, Cargo manifests, the Makefile and build scripts).
It describes what Gallium supports, as the user meets it. No test
results reported by people, no decisions or their dates, no intentions.
Anything else goes elsewhere: the design, crates, stack, protocol,
storage format and trust model to `ARCHITECTURE.md`; test suites,
emulators and fuzzing to `TESTS.md`; runs on real devices to
`HARDWARE.md`; security issues to `SECURITY.md`; ideas to `IDEAS.md`;
what is coming next to `PLAN.md`. When something from `PLAN.md` is
built, it is described here from the code and removed there.

## Status at a glance

| Area | State |
|---|---|
| Wallets | BIP39 and SLIP-39 seeds, private keys, brain-wallet and SATSCARD sweeps, watch-only, multisig, hardware wallets |
| Backend | Electrum protocol over TCP/TLS/SOCKS5 (Tor); several servers compared or split; SPV on mainnet |
| Networks | mainnet, Testnet4, Signet (public servers, no SPV checkpoint), regtest, demo |
| Platforms | macOS (Apple Silicon, signed and notarized `.dmg`), Linux and Windows builds (x86-64, aarch64) |
| Hardware | Passport (QR), Keycard Shell (QR), BitBox02, Trezor (Model One, T, Safe 3, Safe 5, Safe 7), Ledger (Nano S Plus, X, Stax, Flex), Coldcard (Mk4, Mk5, Q; USB or files), Coldcard Q (QR), TAPSIGNER and SATSCHIP (NFC), Tangem cards and rings (NFC), Keycard (NFC) |


## Starting Gallium

- What is opened is `gallium-launcher` (on a Mac: `Gallium.app`, on Linux:
  the menu entry). It has no window; it starts Gallium, and the signer and
  the Bluetooth program when they are needed, and ends when Gallium is
  closed (`ARCHITECTURE.md` §1). Started by itself, `gallium` opens it.
- Opened again while it runs, Gallium comes to the front; no second one
  starts. (On Linux only where the desktop gives the user a runtime folder,
  `$XDG_RUNTIME_DIR`. On Wayland it asks to come to the front with the token
  the desktop gives what is opened from its menu; typed in a terminal
  without one, no second Gallium starts, but the window may stay where
  it is.)

## Wallets

One wizard serves New wallet and Import wallet; they differ only in the
first page, its choices grouped under headings. From then on the steps are
down the side, with what is being set up above and the network below; Back
buttons only, the steps are not clickable. A seed, typed keys or a device
has a card that says how it stands, with its button. The last page leads with
what restores the wallet. One wallet
holds several accounts (for example native and nested segwit from one
seed). A hardware wallet's accounts are found, not chosen: all standard
types are looked up, those with history ticked, a fresh one gets Native
SegWit.

- **Signing test** (pipe 25, `TestSigning`; `gallium_hw::proof`): an
  optional step for every wallet with keys on a hardware wallet, Passport,
  Keycard Shell and Coldcard Q included, and for a multisig's keys in key
  files. Its window explains the test, lists what a device with a screen should show and when to decline, has a card with a button per device and key file, and counts those passed; it
  opens once after a wallet with a hardware wallet is made or imported (Skip closes it; the
  button says Done once all have passed; a new vault's key files are shown
  as passed, tested by the signer as it was made) and any time with Wallet → Signing test…. The signer comes up only when a button is
  clicked: the device signs a transaction that spends a made-up coin at
  the wallet's first address (each account's; the multisig's) back to the
  wallet, a PSBT as in a real send, by the same driver call (Passport,
  Keycard Shell, Coldcard Q: by QR codes). The coin is on no chain, so it can never be sent. The signer
  checks the signature against the address's key and tells the app only
  whether it passed. The coin is 1 sat (0.00000001 BTC), paid back
  whole, with no fee. A device with a screen signs once per account, a
  card for all accounts at once. For a key file the signer asks for its
  password, signs and checks by itself. Keys on the signer itself (seeds,
  private keys, each of a multisig's seeds) are tested without asking
  when the wallet is made or an account is added; if that fails, nothing
  is made.
- **BIP39 seed** (pipe 5). *Import*: `EnterSeed` → seed words typed only
  on the signer (random order, decoy words, its own shuffleable keyboard,
  completion from the word list), optional passphrase. The signer keeps
  the seed in memory and answers `SeedReady` with the fingerprint and the
  xpubs of accounts 0–4 of BIP44 (`1…`), BIP49 (`3…`), BIP84 (`bc1q…`) and
  BIP86 (`bc1p…`). The app looks them up on the first server
  (`electrum::look_up`: its own connection and Tor circuit; 20 receive +
  20 change addresses; account n+1 only if n has history) and ticks the
  used ones. While a type's last account has history, the app asks the
  signer for five more (`ReadAccounts`) and looks those up, up to number
  99, and says so if it stops there or cannot go on. A USB, Bluetooth or
  NFC device is read again for them at the click of a button, and must be
  the same wallet; a QR device has to export them. A device read
  by cable or NFC is first asked for accounts 0–4 of each of these types that
  it has. Every
  account of a device's export (a Coldcard's file, a QR code) is looked up
  and listed, whether or not the ones before it have history. The button is there
  after every lookup, for seeds too: it looks up the next five of each
  type and those left out before, whether or not the ones before them
  have history. Another path can be added as typed: the
  purpose it begins with (44', 49', 84', 86') names the address type,
  which can be changed and for any other path has to be chosen; what
  speaks against it (`core::path::cautions`: another type's or multisig's
  purpose, another network's coin type, a step that is not hardened) is
  said, and in the Information window it has to be added twice. A path for
  a new seed with any of these is refused. Counts and balances are
  the server's word, used only for the ticks. *New*: `NewSeed` → the
  signer collects randomness (200 mouse samples over a pad, 40 keys, each
  event with its nanosecond time hashed into a pool) and mixes it with 32
  OS bytes (SHA-256(tag ‖ OS ‖ pool), so never weaker than either); words
  one per page, three asked back, the passphrase twice if chosen.
  *Create*: `CreateFromSeed` → the signer shows each account's first
  receive address, asks for the file's password and writes the wallet.
  Gap limit per wallet (default 20).
  After 20 unused receive addresses in a row, New address first explains
  that funds sent to the next one are safe but that a wallet restored from
  the seed, here or elsewhere, may need more addresses generated by hand to
  show them; "New address anyway" makes it. A sweep to such an address says
  the same.
- **Electrum seed** (pipe 20, `EnterSeed` with `electrum`): Import →
  Seed words → Kind "Electrum seed", 12, 13, 24 or 25 words, typed on the
  signer like BIP39 words (completion from BIP39's list and Electrum's
  old 1626-word list). The type is found from the words
  (`core::electrum`, Electrum's normalization and seed-version prefixes);
  a phrase that is valid BIP39 too is asked about on the signer ("electrum"
  or "bip39", clicked or typed); BIP39-only words go on as a BIP39 seed.
  Standard (P2PKH at `m/0/*`, change `m/1/*`) and segwit (P2WPKH at
  `m/0'/0/*`, change `m/0'/1/*`) seeds are restored, with the extension
  (Electrum's passphrase) if ticked; 2FA seeds are refused as not
  supported. `SeedReady` names the type and has its one account, which
  is looked up and is the wallet's only one; the signer refuses other
  accounts for it, on creation and with Add account. The type is kept
  with the words (wallet file or key file); Show seed names it before
  the words.
- **Old Electrum seed (1.x), legacy** (pipe 22): the same entry, 12 or 24
  words of Electrum's old list, or (pipe 23, `EnterSeed` with `hex`) the
  same seed as 32 or 64 hex digits: asked four at a time in a random
  order with decoy digits, on a keyboard of the 16 digits that can be
  shuffled. Hex has no checksum, so the signer shows the digits to
  compare with the paper, then says the seed is kept as its 12 or 24 old
  words (`core::electrum::mn_encode`), which Show seed shows. No
  extension (one ticked is refused; not offered for hex). Marked as legacy throughout: its
  type is "Electrum old seed (1.x, legacy)"; before it is kept the signer
  shows a LEGACY SEED warning page (not BIP32, legacy addresses of
  uncompressed keys, higher fees, only Electrum and Gallium read it,
  think of moving the coins to a new seed). The wallet has one keychain,
  "Electrum old seed (legacy)": uncompressed P2PKH keys in Electrum's
  old sequence from the seed's master public key, receive and change
  chains as for an account, looked up on the server by that key before
  the wallet is made (the wizard row: "Legacy (P2PKH), uncompressed keys,
  not BIP32"). Its origin reads "legacy: Electrum old seed [fingerprint]"
  (Electrum's fingerprint of the master public key), an address's path
  `0/n` or `1/n` after it, not `m/…` (app: Receive and address details;
  signer: the wallet's LEGACY SEED page, reviews "legacy Electrum 1/n");
  Information shows its master public key and "legacy: an old Electrum
  seed (1.x), uncompressed keys, not BIP32". Sending,
  review, hold-to-sign, message signing and Export private keys
  (`p2pkh:` uncompressed WIF, as Electrum exports) work as for other
  single-key wallets; fees count each input's 65-byte key. Backup text
  gives the master public key for Electrum's "Use a master key" (watch
  only) and says there is no descriptor. It can go in a key file; it is
  no multisig key (refused), and Add account is refused. Show seed
  heads its words with an ELECTRUM · LEGACY warning page. *New* (pipe 21, `NewSeed` with `electrum`): the
  seed page's Format "Electrum seed", for Native SegWit (a segwit seed)
  or Legacy (a standard seed) at account 0 without another path (else
  the page refuses to make it). The randomness is collected and mixed as
  for BIP39 (32 bytes) and drawn as SHA-256(key ‖ counter) blocks; the
  seed is made as Electrum's `make_seed` does (132 bits as 12 words, the
  last not zero, counted up to the first phrase of the type that is
  neither an old seed nor valid BIP39: 12 or 13 words). A page before
  the words says to mark them as an Electrum seed; three are asked back;
  the extension is asked twice if ticked. The wallet gets the seed's one
  account.
- **SLIP-39 shares** (pipe 6, `EnterShares`): each share typed like seed
  words (its own 1024-word list); the signer shows what is missing (shares
  per group, groups) and combines them (Shamir over GF(256), RS1024,
  Feistel/PBKDF2 with the passphrase); checked against Trezor's reference
  vectors. The wallet has no words to show.
- **Private keys** (pipe 6, `EnterKeys`): WIF keys pasted one at a time
  in a password-style field on the signer, never in the app. Each key is
  looked up in every type it can have (uncompressed: legacy only); used
  types are ticked, else Native SegWit. A private-keys wallet can start
  empty (`CreateEmptyKeys`); keys are imported into it later (Wallet →
  Import private keys…, only into such wallets), and Receive offers
  "New key…" (a fresh key the signer shows for backing up).
- **Wallet → Sweep…**: the wizard offering only what can be swept
  (private keys, a SATSCARD, a brain wallet; the same as their cards
  under Import), to the open wallet. **Sweep private keys**: finds the
  keys' coins and sweeps them into an open wallet. **Brain wallet** (pipe 6,
  `EnterBrain`, sweep only): SHA-256 of the phrase, compressed and
  uncompressed. The app finds the coins (`electrum::unspent`: each parent
  must hash to its txid and pay the script), builds one sweep
  (`core::sweep`) to a fresh address of an open wallet, the signer reviews
  and signs (`SignHeld`), the app broadcasts. Nothing is saved. The last
  step has the fee rate (1 to 300 sat/vB, at first the default fee of
  Settings, as in Send; Slow, Normal, Fast from the server's estimates), the fee and what arrives, with the fee
  warnings of a payment. The address counts as given out once it is sent.
- **Sweep a SATSCARD** (Import or Wallet → Sweep…; pipe 18): Destination, Card, Sweep. "Read it on the signer" (`ReadSatscard`): the signer reads
  the card on an NFC reader without its code and answers each slot's
  state and address (`Satscard`); a card for another network than the
  destination wallet's is refused. The app lists
  the slots that hold or held a key (sealed or unsealed, the address with a
  Copy button, the coins; of a sealed slot other than the active one the
  card gives only the address's ends, which cannot be copied) and looks up
  the coins on the active sealed slot and the unsealed ones
  (`lookup::start_balances`). "Unseal and sweep…" (`SatscardKeys`,
  `unseal`): the signer warns that unsealing cannot be undone (✓
  unseals), asks the card's code, unseals the active slot and takes the
  keys of every unsealed slot; "Sweep unsealed slots" takes those keys
  without unsealing. The keys are kept like private keys for one sweep
  (`KeysReady`), then swept as above. Details in "Hardware wallets" →
  "TAPSIGNER and SATSCARD".
- **Watch-only**: xpub/ypub/zpub (and tpub/upub/vpub) with an optional
  origin `[fingerprint/path]`; descriptors `pkh`/`sh(wpkh)`/`wpkh`/`tr`
  with `/<0;1>/*` (checksum checked) and `wsh(sortedmulti(…))`, or a
  receive (`/0/*`) and a change (`/1/*`) descriptor on a line each; one of
  the two alone is refused, and so is a key without a range; single
  addresses (P2PKH, P2SH treated as nested segwit, P2WPKH, P2TR). Created
  and extended through the signer, which shows each account's first
  address and each address before adding it (Wallet → Watch xpubs or
  addresses…, or a right click on an address that is not the wallet's in a
  transaction or the explorer: "Watch this address…", which asks first).
  A single watched address is taken out again the same way ("Stop
  watching…" on its row in Addresses, "Stop watching this address…" on its
  card), after asking and a confirmation on the signer: with it go its
  label and the transactions that were only its own. Not while a payment of
  the wallet is on review, and not one address of a watched xpub. A
  watch-only wallet can be left empty: its explorer still works, and more
  can be watched later.
  Watch-only wallets build unsigned transactions; they are
  spent by Copy PSBT / Paste signed PSBT, or by files (see "Sending").
- **Watched addresses in a wallet with keys** have no key: their coins
  cannot be spent, frozen or received to, are marked "watched only" ("a
  watched address" in the flow view, without the green of the wallet's own) and
  sit outside the balance on a "Watched" line (dashboard, status bar). An
  unconfirmed spend from one is checked against the key revealed in its
  input.
- **Multisig** (pipe 6 and 11, `core::multisig`): `sortedmulti` behind
  P2WSH or P2SH-P2WSH, 2 to 15 keys; see "Multisig".
- **Hardware wallets**: see "Hardware wallets".

Every wallet's network is fixed at creation and shown in the title bar.
Demo wallets are flagged and open only with `--demo` (and real ones only
without it).

## Compartments and coin control

- Every address belongs to one compartment; coins inherit it (a coin can
  be reassigned on its own).
- The builder refuses inputs from more than one compartment unless the
  user ticks "Allow mixing for this transaction" and confirms it; the
  signer's policy refuses mixing as well unless that rule is off.
- A change address counts as used once the signed payment is sent, copied
  or given to a server that does not answer, not when it is signed
  (`Wallet::hand_out_change`). Change never goes further than 20 addresses
  past the last one seen on the network, where a wallet restored from the
  seed still finds it: when payments that never went out used all of those
  up, one of them is used again, with a warning (`Wallet::peek_change`).
  The signer checks this for itself: it looks up the last change address
  used in the wallet's transactions, counting only those the wallet's own
  keys signed, and warns before change that goes more than 20 past it
  (`Wallet::last_signed_change`, `far_change`; not in demo wallets).
- Change goes to a fresh change address of the source compartment, same
  script type as the inputs where possible. It can be split into N
  outputs (fresh addresses, uneven random amounts; default in Settings,
  per transaction in Send).
- Coin control is the default send flow; automatic selection never
  crosses a compartment. Unconfirmed payments from others are not spent
  unless Settings allows it (own unconfirmed change is). Newly mined coins
  are not spent before their 100th confirmation, and count as unconfirmed
  until then.
- Freeze coins and addresses; incoming coins from others below a
  threshold (Settings, "Freeze small incoming coins"; 0 turns it off) are
  frozen once when first seen.
- Each compartment has a colour (presets or any `#rrggbb`); address and
  coin rows are tinted with it; change shows as "segwit change" etc. in a
  Type cell striped in that colour.
- **Compartments** (`gui/src/app/funds.rs`): each with its confirmed,
  pending, frozen and total amount; for the selected one what can be spent
  now, and the ways to receive into it, send from it and see its coins,
  addresses and history. "New compartment…" and "Edit…" ask for name and
  colour in a window. "How compartments work" is folded.
- **Coins**: found by label, address or outpoint, by compartment and by
  state (available, frozen, pending, watched, selected). A coin is called by
  the label of the transaction that made it, or by its address's, and change
  and payments to oneself say so. Notes tell a coin frozen itself from one
  frozen with its address; Unfreeze changes only the coin. Below the list,
  what is selected: how many, their amount and how much of it can be spent
  now, each compartment's share, and how many the filters hide, with "Show
  selected". Double-clicking a coin opens the transaction that made it, with
  the output marked.
- In Coins and Addresses a right click selects its row and opens the menu,
  which is for what is selected; on one of several selected it keeps them.
- "Assign to compartment…" for the selected coins or addresses asks in a
  window that says what it changes; nothing is sent. Coins assigned on their
  own stay where they are when their address is assigned.

## Sending

- **Send tab** (`gui/src/app/send.rs`): Payment, Spend from and Network
  fee, beside a preview. One recipient has an address and an amount; Max
  says what it covers and what arrives. "Pay multiple…" (or pasting a
  list) takes `address, amount` lines, `!` for everything else; the list is
  kept while one recipient is paid. Slow, Normal and Fast show their rate,
  what this payment would cost at it and the rough wait the server was
  asked about (24, 6 and 2 blocks); Custom takes a rate from 1 to 10 000
  sat/vB. The page says when the rates are Gallium's own defaults or the
  server is not connected. "Advanced options", folded with a summary: RBF
  (on by default, Settings) and 1 to 8 change outputs.
- **Payment preview**: what goes to others and to yourself, the fee, the
  change, what the wallet's balance decreases by, the size and the coins,
  or why it cannot be made. The figures come from the plan the transaction
  is built from (`Wallet::estimate`) and give out no address.
- **Choosing coins**: "Choose coins…" on Send and "Edit selection…" in the
  preview and in Review open one window with the proposed coins ticked:
  search by label, address, amount or outpoint, group by address, sort by
  amount, coins that cannot be spent with the reason, other compartments,
  and the totals with the estimated fee and change, selected coins that are
  not shown counted. Only the ticked coins are spent, never others added.
  Cancel changes nothing; "Use automatic selection" is a choice of its own.
  Coins of several compartments need the tick and `MIX`, again for every
  other selection. Picking another compartment on Send asks before it
  clears chosen coins. From Review it makes a new review; once something is
  signed, the coins are fixed.
- **Links**: BIP21 `bitcoin:` links pasted into Send fill in
  address, amount and label. A link with an unknown `req-` parameter, a
  wrong amount or a parameter given twice is refused as a whole, on the
  page, at Pay and in a list of payments; in a list, a link's own amount
  must be the line's.
- **Broadcast** (`sending.rs`; a payment, a loaded transaction, a sweep):
  goes to one server. If that fails it says why and offers to try again, as
  often as wanted, or the next server by name when several are on, and to
  copy the raw signed transaction (a loaded one was pasted). If a server did
  not answer it says that the payment may be on its way all the same, and
  records it: History shows it as "Not seen" until a server has it, and its
  coins stay kept for it unless it is cancelled there (`record_unsure`). A
  server that has the transaction already counts as sent; otherwise the
  txid it returns must equal the computed one.
- **Too large**: a payment above what nodes pass on (400 000 weight units)
  is refused with its size and number of coins; a sweep of too many coins
  takes the largest and says how many are left for another one.
- **Address types without rules**: paying a witness version Bitcoin has no
  rules for yet brings a warning in the review and on the signer that
  anyone could take the coins (`core::types::no_rules_yet`).
- **Fee warnings**: above a fee rate and above a fee percentage (both in
  Settings) the builder warns; the signer's policy refuses past its own
  limits.
- **Fee bumps** (`core::bump`): increase fee and cancel (RBF, BIP 125
  rules, extra coins only from compartments already spent, confirmed only)
  and speed up with a child (CPFP, priced for the pair). Built from the
  wallet's own copy of the transaction, never from server data.
- **Review dialog** starts with what goes to others and to yourself, the
  fee and what the wallet's balance decreases by. "PSBT & transaction
  tools" (copy and paste a PSBT, files, raw hex) is folded, and open for
  watch-only and multisig wallets.
  It combines signatures: "Continue to signer…" (this wallet), sign with
  another open wallet holding a key, sign on a hardware wallet per key,
  Copy PSBT / Paste signed PSBT. Multisig signers are steps; the next
  starts by itself.
- **Files on a drive** (`gui/src/txfiles.rs`): "Save / read file…" in the
  review of every transaction, whatever signs it. "Save PSBT" writes it to
  the top of the drive picked (a memory card, a USB stick; not the system's
  own disk) as `gallium-<first 8 of its ID>.psbt`, with a number added
  where another file has that name: no file is replaced or deleted. "Read
  signed file" looks at the top of every drive for `.psbt`, `.txn` and
  `.tx` files (at most 5 MB, no links or hidden files) of the same
  transaction, by what is in them, and adds their signatures as a pasted
  PSBT's: those that verify. A finished transaction will do too, as a
  Coldcard set to delete PSBTs leaves. Once the transaction is signed, the
  button is "Save to a drive…" and saves it as hex,
  `gallium-<first 8 of its ID>.txn`, to send later or from another
  computer. The signer is not involved, so its
  review and policy do not apply to what is signed this way, as with Copy
  PSBT: the device's screen is the check.
- **Load transaction** (Tools): a PSBT (base64 or hex) or raw hex;
  "Load from file" puts one in the text box from the top of a drive
  (`.psbt`, `.txn` or `.tx`, as text or bytes; of several files one is
  chosen from a list). It previews any transaction, signs a cosigner's PSBT in its own window,
  copies raw hex. Raw hex is said to hold no partial signatures.

## History and display

- **Tabs** per open wallet (+ follows the open tabs, a new wallet's tab
  comes forward); in each: History, Send, Receive (Receiving/Change
  sub-tabs), Addresses, Coins, Compartments.
- **History** opens with the whole wallet, whatever the list is filtered
  by: the balance, what is available to spend (the coins a payment may use
  now; "signed elsewhere" in a wallet without keys), frozen and watched
  coins, and what is pending in and out, each only if there is any. "2
  pending transactions" leads to those rows.
- **Balance over time**: a step chart (240 columns, min/max per column,
  hover tooltip) of the last month, 3 or 6 months, year, or everything; a
  shorter range opens with the balance before it. Where watched coins were
  ever received, the chart and the balance column count them, and say so;
  the wallet balance does not.
- **A transaction in the list**: its label or what happened (received, sent,
  a payment to several, a transfer to yourself), an arrow, and below it the
  address (monospace), or for a transfer the amount moved, the coins combined and the
  fee. A transfer shows both compartments ("Default → Savings"). One column
  ("Confirmations") has them or the status; "Net amount" is what the
  wallet's balance went up or down by, fee included, change left out. A
  right click opens the details or the explorer, asks for a label, or copies
  the transaction ID. Replaced, cancelled and conflicted ones
  show no change; the first two sit before their replacement, and none of
  them is pending.
- **Finding one**: by compartment, by label, address or transaction ID, and
  by All, Received, Sent, Transfers or Pending. It says how many of all are
  shown, and "Clear filters" shows all again. For one compartment the net
  amount and the balance after each transaction are the compartment's own
  (`Wallet::compartment_history`; a coin moved to another compartment counts
  there from the start). Searched, or by kind, the list has no balances.
- **Flow view** for every transaction and for review: inputs (compartment,
  address, amount) → outputs (external / change / own receive) and fee
  (sats, sat/vB, % of amount), drawn as a Sankey flow with QR codes.
  Each card shows the whole address in groups of 4, with its label
  below; the cards grow with it. The cards of the wallet's own addresses,
  change too, are green, in review, the Transaction window and the
  explorer. A right click on a card copies its
  address; a click on its QR code shows the code large, with the address
  and "Copy address" below it.
- **Transaction window** (`gui/src/app/tx.rs`): on top what it did, when,
  in which wallet, its confirmations, and its figures: received, the amount
  and the compartment; sent, what went to the recipients, the change, the
  fee and what left the wallet; a transfer, the amount moved, from where to
  where, and the fee. If others paid in too it says that who paid whom
  cannot be told. Until it is confirmed it says what it waits for and
  whether it can be spent already; replaced, cancelled, conflicted or on no
  server, what that means, with a link to the transaction that took its
  place. This follows the wallet while the window is open. Then the label to
  edit and the flow view, and "Transaction details", folded: its ID, block,
  size, fee rate, whether it signals RBF, compartments, whether it was sent
  from here or reported by the server, and copying it raw. "Copy transaction
  ID" is always in view. Right-clicking an address of the wallet there leads
  to it on the Addresses page.
- **Explorer** (`gui/src/app/explore.rs`, `chain::explore`): "Explore…" in the
  menu of a transaction in History, and the buttons of the Transaction window
  and of the window with an address's transactions, open a window of its own, where a tree of
  transactions grows from there (Tools → Explore… opens an empty one), each in the same flow view. ‹ beside an
  input adds the transaction its coin came from, › beside an output the one
  that spent it, and a line connects the two. Pressed again, it hides that
  one and what is connected only by way of it, and then shows them again
  from memory. What is drawn stays where it is, unless more is shown of a
  transaction above it. Every coin that connects two transactions stands out
  by the colour of its arrow and ribbon.
  - The tree is dragged or scrolled along, and zoomed from 10 to 200 % by a
    pinch (touchpads on macOS, touchscreens), Ctrl (⌘) and the wheel, or
    buttons; "Show all" fits it into the window. With the keyboard: arrow
    keys, +, − and 0.
  - A click on a transaction picks it: its amounts, fee, size, block and ID
    are at the top. Back and Forward go through those picked, Home to where
    it started. A transaction ID can be searched, or added to what is drawn:
    what is connected to nothing there goes below the rest. Several explorers can be open, each
    resized and maximized by itself.
  - An address can be searched or added too. If it has one transaction, that
    is drawn; of several, a panel beside the tree lists the newest 500 with
    their blocks, each to be added by itself, and what the user's lists of
    known addresses say of the address. The panel folds away. For an address
    of the wallet nobody is asked.
  - "Reset" empties the window, after asking; what was loaded is kept until
    the window closes.
  - The wallet's own transactions are shown from the wallet, and so is what
    became of its own coins, without asking anyone. Any other
    transaction is asked of one server, the one that has been asked about
    the first transaction already, on a connection of its own; the window
    names it and says that it sees what is looked at.
  - A transaction must hash to its ID, and so must those the amounts of its
    inputs and the fee are taken from. Its block and time, and that an
    output is not spent, are the server's word, and its signatures are not
    checked; the window says that what the server says of blocks is not
    checked.
  - What spent an output is looked for only when its › is pressed. A server
    with Electrum protocol 1.7 is asked just that; a Fulcrum server (Electrum
    Cash protocol 1.5.1 or later) for what its address did from the coin's
    block on; any other for all that the address ever did. Of a history up to
    500 transactions are looked through; for a busier address, or where the
    server refuses, it says so. An output not spent yet has a faint ›, which
    looks again.
  - Before a server of the last kind is asked for all that an address ever
    did, for a coin or an address searched for, the window asks the user, as
    some need minutes for a busy one; "Do not ask again in this window" is
    for all later ones. An address of the wallet needs no asking.
  - A lookup is waited for up to 10 minutes, as a server can take minutes to
    read a busy address; from 5 seconds on the window counts them and says
    why. Meanwhile the rest of the tree can be used. Going elsewhere does
    not end it: what it finds joins the tree without moving the view.
    Pressed again, it is not asked again; up to 4 are on their way at once.
  - A transaction with many inputs or outputs begins with 8 of each, the
    coins followed and the wallet's own first; a card says how many more
    there are, and its + draws 20 more, up to 100. With inputs from more
    than 500 transactions the fee is not known.
- **Receive**: on the left the compartment, account (or the type of a new
  key) and an optional label; on the right the address chosen, with its QR
  code, whether any transaction was seen on it, copying it, and showing it
  on the signer or on a hardware wallet with a screen that has the wallet or
  one of the vault's keys. Its type, account, address index, key origin and
  compartment are folded; Sign message is there only where one key signs. A
  label belongs to its address: a new one gets only what was typed for it,
  never the label of the address shown before. Below, the compartment's
  addresses, newest first, with label, type and how many transactions paid to each; past
  500 it says how many older ones are left to the Addresses tab.
- Addresses grouped in 4s, first and last group emphasised. Receive and
  the flow view share the groups out evenly over the lines: legacy and
  P2SH 5 + 4, native SegWit 6 + 5, Taproot and P2WSH 8 + 8 (6 + 5 + 5 on
  Receive).
- **Addresses**: receiving or change, by compartment, label or address, and
  state (with balance, used, never used, frozen, watched); those prepared
  ahead are shown on request. Below the list, the selected address in groups
  with its balance, transactions, type, account, path and label, and whether
  coins of it are in other compartments; for several, their number, balance
  and compartments. In a narrow window the list leaves out account and type.
  "Add 10 more" derives ten more of the kind shown, for every account
  (`Wallet::derive_more`), clearing filters that would hide them: they are
  watched and saved with the wallet, and once some are more than 20 past the
  last used one it says that a restored wallet does not look that far.
  Double-clicking an address lists its transactions (its share of each); the
  chosen one opens in the Transaction window or in the explorer.
  Addresses and Coins select like desktop lists (click, Ctrl/⌘, Shift,
  right-click) or by the checkbox of a row, and sort by any column.
  In History, Addresses and Coins the line after a column changes that
  column's width alone: those on its right move along, and a list wider
  than the window scrolls sideways with its header. History, Addresses and Coins
  share their rows' height and look; "spend from" works on selected coins and
  addresses, and is offered for an address only if it has a coin to spend.
- **Advanced options** in the wizard (a new wallet's account number and
  derivation path; a multisig's address type and vault number) are folded.
  A folded one that holds a changed value says the path in use, and the
  warning about a path other wallets will not look at stays shown. A
  multisig's passphrase box is in the dialog that adds or imports a seed. A
  new seed's format (BIP39 or Electrum) is folded too.
- **Connecting a hardware wallet** (`gui/ui/connect.slint`): the same page for
  every device: numbered steps, a card with how it connects and whether it
  was read, a note on passphrases, and help folded away. The multisig
  wizard's dialog shows the same steps, with a multisig's menus. For a Trezor,
  USB is the main button and Bluetooth a second one where there is Bluetooth.
- **To restore this wallet you need** (`core::restore`): the wizard's last
  page and the Information window list what brings the wallet back where this
  computer is lost, naming things to keep and never a secret: the seed words
  or shares; the passphrase (the wizard knows whether one was used, the
  window says "if you set one"); a key file and its password, or its words;
  a hardware wallet or the backup made when it was set up, and its
  passphrase; private keys; or, to watch only, the public keys and addresses.
  Then each account's type and path, with those other wallets may not look at
  by themselves. For a multisig: the descriptor or setup file, how many of
  the keys spend, and where each comes back from. Last, that labels,
  compartments and frozen coins are only in the wallet file.
- **Information window** (Wallet; `gui/src/app/info.rs`; what a button did is
  said right below it), a sidebar of five pages. What they say of the keys
  comes from the wallet itself (`core::custody`, `core::restore`).
  - Overview: name, network, type, a multisig's spending rule and its vault
    number (where every key's path has the same), file, and encryption with
    a button to set the password. Without one it says what the file gives
    whoever finds it: enough to spend, some of a vault's signing keys, or
    only a look at the wallet. The signer says the same before it writes a
    file without a password. Then what was checked, and how many keys were
    tested beside how many must sign.
  - Backup: for a multisig its setup to save, copy or test with the last
    comparison, how many keys may be lost, and a card for each key with what
    to keep; for a wallet on one device or key file that key's card and each
    account's type and path to copy; for others the seed words and what
    restores the wallet. Then the records only the wallet file has.
  - Accounts: a card for each account or key with its path and fingerprint,
    and a button to copy it; extended public keys and a multisig's descriptor
    are folded. "Add account" where the wallet has a seed of its own.
  - Export to other wallets: Sparrow, Electrum (not for Taproot) and Bitcoin
    Core; for a multisig also Specter and Nunchuk, and to register it on them
    Coldcard, Passport and Keystone. Each says what using the wallet there
    gives and that it cannot pay, then its steps and just what it takes
    (`backup::exports`), marking what was copied. Below, the first three
    receiving and two change addresses with a QR code to compare; an address
    pasted from the other wallet is found among those known here, with its
    number. For the applications but Bitcoin Core (it takes no seed words) a
    folded part at the end says how to pay from there too: how many keys
    must sign, a warning not to put two of a vault's keys into one computer
    or a hardware wallet's words into any, what each key needs (words or
    Shamir shares, what a key file was made from, the hardware wallet itself
    added there, or whoever else has it), the seed words on the signer, the
    type and each key's path to copy, and what to make sure of before
    removing Gallium. All formats in one text are folded (see "Key storage").
  - Details: the server, its status, protocol and checked headers, whether
    the connection is encrypted and goes through a proxy; the file's
    encryption, where each private key is and what the signer does with
    them; gap limit and auto-freeze.
- **What was checked** (`core::checks`; Information, for a wallet with a key
  on a hardware wallet or a multisig's in a key file): for each such key the
  day (UTC) it last passed the signing test, or its device last gave exactly
  the vault's public key in the wizard; for a multisig also the day a saved
  setup last matched. The other keys of a multisig are listed as not tested
  from here. Kept in the wallet file by the app, as a memo: nothing depends
  on it.
- **Menus**: macOS menubar (File, Wallet, View, Tools, Help) and the ☰
  app menu (Wallet, View, Tools submenus, Settings, Keyboard shortcuts,
  About, Quit) show the same items, from one list each made in
  `App::refresh_menus` (the `AppMenus` global): in ☰ the File items
  (new, import, open, close wallet) head the Wallet submenu; Settings,
  About, the shortcuts and Quit sit in File and Help on the menubar.
  Items for an open wallet are shown but cannot be chosen while none is
  open. Amounts in BTC or sat. About carries the license, the source
  repository's address (github.com/gallium-wallet/gallium) and a text
  credit for Slint.
- **Settings** (`gui/ui/settings.slint`): a sidebar of five sections, each
  a page of cards whose rows give a title, a short description and the
  control (switch, list, number or text field). General: amounts in BTC
  or satoshis, notifications. Transactions: default fee (Slow, Normal, Fast), RBF, change
  outputs, spending others' unconfirmed payments, the two fee warnings,
  freezing small incoming coins. Servers: the server list (see "Server
  trust model"; "Add…" opens a form for host, port, network and TLS) and
  several servers at once. Devices: the signer's switches (see "Devices
  on or off"; they apply at once, not on Save) and a row that opens the
  signer's Settings. Privacy and security: the SOCKS5 proxy, a row that
  opens Server certificates, what the signer does. Other changes take
  effect on Save; Cancel drops them all.
- **Security alerts** (Tools, and a ⚠ count in the status bar) as a list.
- **Notifications** (Settings → General, off by default;
  `core::news`, `gui/src/notify.rs`): the system's own, when a payment
  from someone else is first seen (saying whether it is confirmed; not
  again when it confirms), a transaction sent from here confirms, coins
  are spent by a transaction not sent from here, or there is a new
  security alert. Only while Gallium runs and the wallet is open;
  macOS shows none (but the test one) while Gallium is the active program, Linux and
  Windows do. Silent: blocks
  older than the wallet's last known one (for a wallet never synced, than
  its opening), by more than two hours, so a restore brings no old
  payments, though one still unconfirmed is news; incoming payments that
  are only dust (below the freezing threshold); transactions that lost a
  conflict. News that come together, such as those since the wallet was
  last open, become one notification with counts, and there is at most one
  every 30 seconds. The text names no wallet and no address; "Show
  amounts" (off) adds the amount when it is about one transaction. A click
  opens the alerts if there is one among the news, else the transaction,
  in the wallet it is about (when it is news in several open wallets, in
  the one it was spent from); if the news are about several transactions,
  it only brings Gallium to the front. macOS is asked for its permission
  when the switch is turned on and saved; Linux needs none, but a program
  of the desktop that shows them (`org.freedesktop.Notifications` on the
  session's D-Bus). Windows shows them unless they are turned off there,
  and only for a program registered with it: while the switch is on, the
  user's registry key `Software\Classes\AppUserModelId\org.gallium.wallet`
  holds the name Gallium; turning the switch off removes it. Where none
  can be shown, Settings or the status bar says so. "Send a test" in
  Settings shows a test notification, on macOS also while Gallium is the
  active program; pressed before the switch is saved, it asks for macOS's
  permission then (on Windows it makes the registry key, removed again if
  the switch is not saved). A click on it opens About.
  Coming to the front: macOS does it; on Windows and X11 the main window asks for it;
  on Wayland the window the click opens does, else the main window
  (`crates/wayland`), where the desktop sends an activation token with
  the click.
- **Address intelligence** (`gui/src/app/intel.rs`, `crates/intel`;
  for users: [`INTELLIGENCE.md`](../INTELLIGENCE.md)): optional lists of known
  addresses, each a SQLite file the user puts into `intelligence/` in the
  settings folder. None comes with Gallium, and the app neither downloads nor
  updates one. Every lookup reads the files on this computer.
  - An address on a list gets the list's name, the name it has there and the
    list's colour on its card in the review, the Transaction window and the
    explorer. The wallet's own addresses stay green. On several lists
    each has a line, those that warn first, and the first gives the colour;
    from six on the last line counts the others.
  - Settings → Address intelligence shows the folder and the guide's address,
    both to copy, and each list with its number of addresses, file and date.
    Each can be turned off, has one of seven colours, and warns or not. A
    new list is on, with the colour and warning it suggests itself. A file
    that cannot be used is shown with the reason.
  - A list that warns puts a warning into the review and the Transaction
    window, for addresses paid to and spent from, at most five and how many
    more; it also says when such a list could not be read. Nothing is blocked.
    The signer does not see the lists.
  - Files are seen when Gallium starts, when Settings opens, or with "Look
    again". A window keeps the lists it was opened with.
  - `intelligence/fetch-lists.py` downloads public lists from their sources
    and writes them in this format; `intelligence/csv-to-list.py` makes one of
    a CSV file, leaving out what is not a valid Bitcoin address.
- **Keyboard and screen readers**: every button, tab, choice card, column
  header, list and field of the app has a name and a role for screen
  readers. Tab reaches them, with a ring around the drawn ones; Space or
  Enter presses them. A list is one Tab stop: ↑ ↓, Page Up/Down, Home and
  End go through its rows, Space chooses one (ticks a coin), Enter opens
  it, and the menu key, Shift-F10 or Ctrl/⌘-Enter opens its menu. A row is
  read as one sentence, an address line by line, and errors, warnings and
  progress are announced when they appear. Escape closes every window but
  the main one (an open list first), as its Close or Cancel does; not the
  review of a transaction that is signed and not sent, nor the wallet
  wizard past its first page, which only their buttons drop. Help →
  Keyboard shortcuts… (also in ☰) lists the keys of the app and the
  signer, each row read as one sentence with the keys in words. The flow view and the balance
  chart have no text version of their own. The signer: see "Signer
  (trusted side)".
- **Server certificates** (Tools): see "Server trust model".
- **Performance**: per-transaction summaries (net per compartment, fee,
  running balance) computed in memory when a wallet loads; virtualized
  tables lay out only visible rows.

## Server trust model

The Electrum server is never trusted; everything it says is verified or
marked unverified (`core::verify`, wallet events):

| Server claim | How it is checked |
|---|---|
| A transaction | Identified by the txid the wallet computes; fetched by txid and dropped unless it matches. |
| Input amounts | Only from parents whose computed txid matches the input; mismatches are ignored and raise an alert. Segwit v0/taproot signatures commit to amounts; legacy inputs carry the full parent in the PSBT. |
| An unconfirmed spend of our coins | Every such input must be validly signed by our key (ECDSA/Schnorr checked locally), else rejected with an alert. |
| Our own transactions | Recorded locally at broadcast with their verified parents; "dropped" claims only flag them; a confirmed one the server no longer lists (reorganised out) counts as unconfirmed again, so that what spent its coins instead can win. |
| Double spends | Resolved locally: confirmed > our own (newest wins) > others. A validly signed spend this wallet did not make raises an alert (seed used elsewhere?). |
| Confirmations (mainnet) | Merkle proof against checked headers (below). Until proven, a transaction is unconfirmed and the status line counts it. A proof that fails twice against the same checked header raises a security alert naming the server. Test networks: the server's word, said in the status line. |
| Fee estimates | Median across servers; high rates warned about. |
| Broadcast | Returned txid must equal the computed one. |
| Amounts | Anything above 21 M BTC is refused everywhere. |

**SPV** (`chain::spv`): the app ships `checkpoints/mainnet.bin` (the
header at a recent height C plus the hash of every 2016th block), made by
`examples/spv_checkpoint.rs` from a full check of every header since
genesis (links, proof of work, difficulty adjustments, median time) and
compared with two block explorers. Headers after C must extend it under
those rules; a block before C is checked by linking its headers to the
next listed hash (electrs has no `cp_height`). Proofs are saved with the
wallet; those within 6 blocks of the tip are rechecked on each connection.

**Connections**: TCP, TLS, SOCKS5 proxy/Tor with names resolved by the proxy, `.onion`
servers, one Tor circuit per wallet. Resync starts from the transactions
in the wallet file; only new ones are fetched. Reconnects by itself.
Servers have a network; a wallet uses the first servers of its own that
are on. Each server in Settings has an on/off switch and a remove
button: one turned off stays
in the list (and in `settings.json`, `enabled: false`) and is never
connected to; turning one on or off reconnects the wallets.
Test networks come with public TLS servers (Testnet4:
blackie.c3-soft.com:57010, fulcrum.theuplink.net:60002; Signet:
mempool.space:60602). `cargo run -p gallium-chain --example
electrum_probe -- HOST:PORT ITEM…` syncs a watch-only wallet from the
command line (a certificate no CA vouches for is printed, and used only
with `TRUST=<SHA-256>`).

**Server certificates** (`chain::certs`, `gui/src/app/certs.rs`): a TLS
certificate a CA vouches for is accepted. Any other one (self-signed, an
unknown issuer, another name, expired, not yet valid) is never accepted
silently: the connection waits and a window shows the server, why the
certificate is not verified, its subject, issuer, validity dates and
SHA-256 (in groups of eight), with Trust always, Trust this session,
Reject and Reject always. A trusted certificate past its expiry date is
asked about again ("You trusted this certificate before. It expired
on …"); trusted while already expired, it is accepted past its date.
One decision covers every wallet using that server; waiting connections
retry within half a second. Lasting decisions are kept in
`settings.json` with what was shown; pins from earlier versions became
trusted entries. Tools → Server certificates… lists the decisions
(lasting, or "this session") to trust, reject or forget (asked again at
the next connection), and copies a SHA-256. "Show certificate…" (in the
question) and "View…" (in the list) show the whole certificate as
browsers do (`chain::certs::details`): subject and issuer by attribute,
validity, version, serial number, signature algorithm, public key
(algorithm, curve or RSA size and exponent, the key), each extension by
name with critical marked (alternative names as DNS / IP / email / URI,
basic constraints, key usage, extended key usage, key identifiers; others
as bytes), the signature, and SHA-256 and SHA-1 fingerprints; Copy PEM.
Lasting decisions keep the certificate (hex, in `settings.json`) to show
later; pins from earlier versions have only the fingerprint. Subject and issuer are shown
with control characters replaced and cut at 256 characters. Settings
shows "TLS, certificate trusted" / "rejected" per server.

**Several servers** (`chain::multi`): Settings → Servers → "Servers
per wallet" (and "How they are used": Compare or Split). Each server has its own connection, checked header chain and
Tor circuit; reports are merged (new once any server lists a
transaction, confirmed once any proves it, dropped once none lists it;
highest checked tip; median fee estimates); a server behind or on
another branch is named in the status line.
- *Compare*: every server is asked about every address, so one server
  can no longer hide a transaction.
- *Split*: each address goes to one server by
  rendezvous hashing with a per-installation key (`privacy_key`); every
  session asks the same server, so none collects the whole wallet over
  time; adding or removing a server moves only its share.

What a malicious server can still do (hide transactions unless several
servers compare, learn addresses) is in `ARCHITECTURE.md` §8.

## Signer (trusted side)

Gallium runs as two processes, and a third that only does Bluetooth
(`ARCHITECTURE.md` §1), for the Trezor Safe 7:

| | Main app | Gallium Signer |
|---|---|---|
| Network | yes | **never** (no networking crates; on macOS and Linux the OS sandbox denies internet sockets) |
| Wallet files | not read or written (macOS's sandbox refuses them; elsewhere see `SECURITY.md` S1) | reads and writes them |
| Passwords, keys | never | only here |
| Hardware wallets (USB, camera) | never | yes |
| Shows | history, balances, Send form | every password prompt, transaction review, receive address, seed words, private key |

- **Passwords**: one per wallet, typed only on the signer (its own
  keyboard available, no OS keystrokes; used in turn with the real one,
  each letter still goes to the end), always under the
  per-installation **security phrase** ("missing? don't type"). A wallet
  may have no password: the signer warns ("Anyone who gets the file can
  spend the coins") and such a file opens in the background without
  bringing the signer up. Passwords are set and changed only on the signer.
- **Open**: the app asks; the signer decrypts and sends only the public
  view (xpubs, addresses, labels, compartments, cached history).
- **Save**: metadata edits arrive as validated requests; the history
  cache as an opaque blob the signer seals without parsing (server data
  never reaches the signer's parsers). Saves cannot change a wallet's
  keys, devices or policy.
- **Keyboard and screen readers**: each new page is announced as one text
  (title, amount, address, seed word or question, the page number and the
  keys that answer it). Enter or → is ✓, Esc or ← is ✕, holding Enter
  signs, and ↑ ↓ and Enter take one of several choices. ✓ and ✕ have
  names but cannot be pressed through the accessibility interface, which
  other programs may use too. When its last window goes away on macOS, the
  signer gives the focus back to the app. The PIN grid of the Trezor Model One needs
  the mouse.
- **Review**: every outgoing transaction is reviewed on the signer,
  whatever signs it, from the PSBT alone (`core::device`): ownership by
  derivation, amounts from full parents, change proven by derivation.
  Hold ✓ to sign. Addresses are derived and shown (QR, grouped, path,
  compartment) by the signer, never taken from the app.
- **Policy** (`core::policy`, in the wallet file, never sent to or taken
  from the app): keep compartments apart (on), most per transaction, most
  per 24 hours, highest fee rate (500 sat/vB), highest fee as % of the
  amount (10 %); zero is no limit. A breaking transaction is refused with
  each broken rule. Limits are changed only in the signer's Settings.
- **Approval log**: every signed transaction (time, txid, sent, fee,
  recipients) and message, last 1000 in the wallet file, in its own window
  (≡ → Approvals…). The signature goes to the app only after the entry is
  on disk.
- **Rename and delete** (start screen, pipe 10): only wallets not open.
  Rename changes the name inside the file (file name stays), re-saving
  with the same key after the password (the header is authenticated).
  Delete: type the name in the app, hold ✓ on the signer; the file and
  its `.bak` move to the wallets folder's `deleted/` with the time in the
  name.
- **Export private keys** (pipe 14): Addresses → Export private key… (one
  or all selected). The signer asks once (hold ✓) and lists `address
  type:WIF` in a window of its own to copy from; keys never reach the
  app. Only for single keys it holds (not hardware, multisig, watched).
- **Start screen and "+" window** list the wallet files with Open, Import
  and New; the app opens nothing by itself.
- **Look**: a virtual hardware device in a frameless window (skins:
  Graphite, Titanium, Signal Orange, Paper), ✕/✓ buttons, hold-to-sign,
  keyboard drawer. Hidden until a request (or a new security phrase),
  then brought to the front (on Linux with Wayland by a token the app gets
  from the desktop, `ARCHITECTURE.md` §4, where the desktop gives them). ≡ menu: theme, Settings…, Approvals…. Packaged as
  `Gallium.app/Contents/Helpers/Gallium Signer.app` (own icon). Beside it
  `Gallium Bluetooth.app` (own icon; not in the Dock, with its window or without).
- **The signer's Settings** (`SignerSettings`): laid out like the app's (both
  are made of `gui/ui/sections.slint`), always dark: four sections in a
  sidebar, each a page of cards. Wallet policy: the open wallet to set, whether
  its compartments are kept apart, and its limits (per transaction, per 24
  hours, fee rate, fee), kept on Save policy. Devices: the switches (see
  "Devices on or off"). Camera: which one to use. Security: the self-check
  (each line enforced, partly, not enforced or not used) and, on macOS, who
  may be listening. All but the policy applies at once. Escape closes it.
- **Lock-down** (`crates/harden`, `ARCHITECTURE.md` §3): the signer is
  sandboxed on macOS (Seatbelt) and Linux (seccomp), with no debugging and no core dumps. It writes only to its own folders and,
  on macOS, to key files in a drive's `Gallium Keys` folder, on Linux (where
  the kernel has Landlock, 5.19 or newer) to drives. On Linux changing the password of
  a key file on a drive is refused, with a message to start Gallium again,
  if the system had no folder for drives when the signer started; `gallium-signer --self-check` prints what the OS
  enforces (exit 1 if something is off); the signer's Settings show the
  same. Below what was tested it names the system's locks and whether they
  are on: Seatbelt on macOS; seccomp, Landlock and AppArmor or SELinux on
  Linux (enforced, only logging, without Gallium's policy, or neither on
  this system). On
  Linux the app's Settings ("Keys and signing") say the same of the policy
  on the app. On macOS the app has a sandbox too, which leaves it its
  settings, the internet and the files it knows on drives; the same page
  says whether your home folder and wallets folder were refused to it, and
  `gallium --self-check` (inside `Gallium.app/Contents/Helpers/Gallium.app`)
  prints it.
- **Secure keyboard entry** (macOS, `secure_typing`): while the signer's
  window has the keyboard and shows a page for a password, seed words, a
  PIN or random keys, macOS gives the keys to no program that listens with
  an event tap. Off again as soon as the page or the window changes. Not in
  the app, where no password is typed.
- **Who may be listening** (macOS, `listeners`): the signer's Settings and
  Gallium's (Privacy and security) each list the programs that asked macOS
  for keyboard or mouse input meant for others, switched on now or not:
  their name, which of the two, whether they are part of macOS, and how
  many have no name macOS gives. Both say that the list is not complete:
  macOS does not tell which programs see the screen or use its
  accessibility features. Read when the Settings open.
- **This computer** (`crates/harden/src/computer.rs`): the app's Settings
  (Privacy and security) say whether the computer started with Secure Boot
  (on, partly or reduced, off, none, not known), and on a Mac also whether
  System Integrity Protection is on, partly on or off, with what that means
  and where it is turned on. Only shown: nothing is refused. Asked once, when
  the app starts; it is what the system says of itself. Read from: on macOS
  the startup policy in the device tree (Full, Reduced or Permissive
  Security) and `csr_get_active_config`; on Linux the firmware's `SecureBoot`
  variable, and `MokSBStateRT`, with which `shim` says that it does not check
  Linux; on Windows the registry (`UEFISecureBootEnabled`).
- **Screen readers on Linux** (`hw::SCREEN_READER`, `lock_down`): on its
  first run, after the security phrase, the signer asks "Do you use one?".
  No: it notes that, ends, and the app starts it again. From then on it
  offers its text and controls to no program (its D-Bus address leads
  nowhere), and where the kernel has Landlock version 9 (Linux 7.1) it
  connects to no local service but its window and the card reader service;
  the self-check tries D-Bus ("Desktop services"). Yes, or no answer: as
  before. Those who have a security phrase already are not asked. The
  switch "Screen reader" in Settings → Devices, the app's and the signer's,
  changes it, from the signer's next start; the app turning it on or off takes
  ✓ on the signer. If the card reader service is installed, or its folder made
  anew, while the signer runs, the signer has to start again to reach it.
- **Emergency stop** (macOS, `on_flood`): after three seconds in a row with
  more than 10 000 messages to the system a second the signer ends itself,
  and Gallium says "it stopped itself: macOS kept it busy without end".
- **What the self-check tries** (`crates/harden/src/lib.rs`,
  `self_check`), on macOS and Linux: it opens a socket on 127.0.0.1 (nothing is
  sent), starts `true`, a program that does nothing, and on Linux opens a
  new file without a name in the home folder, so nothing is left behind.
  On macOS it asks the system whether the signer could make a file in the
  home folder or in `LaunchAgents`, and makes none.
  Each must be refused; which lock refused it is not told. They test what
  the signer always has: Seatbelt on macOS, seccomp (socket, program) and
  Landlock (file) on Linux. AppArmor and SELinux are not tested: the
  self-check only reads what the kernel says of them (`policy.rs`).
- **The self-check in the audit log** (Linux with auditd): each run leaves
  one refusal, the test file, `/home/<user>/#<number> (deleted)`. That is the
  check working, not an attack. Seccomp's refusals, the socket and the
  program, are not logged. On Ubuntu Landlock is asked first and logs it
  (kernel 6.15 or newer); on Fedora, with the package, SELinux is:
  `denied { write }` on the home folder. To look:

  ```
  sudo ausearch -i -ts today -m LANDLOCK_ACCESS     # Fedora without the package: Landlock
  sudo ausearch -i -ts today -m 1423                # Ubuntu: the same, by number
  sudo ausearch -i -ts today -m AVC | grep gallium  # AppArmor and SELinux
  ```

  A Landlock line names no program; the line after it (`LANDLOCK_DOMAIN`,
  on Ubuntu `1424`) does. Any other refusal that names `gallium` is
  something Gallium was not allowed to do.
- **Pipe** (`crates/pipe`, `ARCHITECTURE.md` §4): any rule break ends the
  session and the app has a new signer started. The status bar shows the
  signer's state (click: show or restart). "pipe N" in this file is the
  protocol version that added a call (`ARCHITECTURE.md` §4).

## Key storage

- **Wallet file** (`<name>.gallium`, format in `ARCHITECTURE.md` §5):
  with or without a password; a `.bak` of the previous save, removed
  when the password is set, changed or removed.
- **Vault** (`core::persist::SealedVault`, `store::vault`): the secrets
  under a random vault key that any of its slots opens; each `Slot` needs
  all its `factors`. Only the `password` factor exists. Vaults from before
  slots are re-sealed on open.
- **Key files** (`store::keyfile`, `signer/keyfiles.rs`, pipe 12):
  `<label>-<id8>.gallium-key`, JSON `{header, vault}`; header (clear, so
  files list without unlocking): format, version, random id, network,
  master fingerprint, label; id, network and fingerprint are the vault's
  context. Always a password. New ones go to `<config>/Gallium/keys`; the
  signer also finds them in `Gallium Keys` at the top of every mounted
  drive. A wallet names its key file like a device (`device` or
  `key_devices[fp]` = `"keyfile:<id>"`) and holds no copy of that seed;
  unlocking asks the wallet's password, then the key file's ("not found:
  connect its drive"). In the wizard: "Keep the seed in: the wallet file
  / a key file of its own"; Import → Seed words → "A Gallium key file";
  multisig rows can be key files.
- **Key file password** (pipe 13): Wallet → "Password of key file
  [fp]…" replaces its password slots (vault key unchanged) and leaves no
  `.bak`.
- **Backup / use elsewhere** (`core::backup`, Information window): per
  account its SLIP-132 key for Electrum (zpub/ypub; none for Taproot) and
  descriptor; per multisig each key as Zpub/Ypub, the descriptor and a
  Coldcard-style setup file (`Derivation: m/…` per key; reads back with
  `parse_import`). Public data only.
- Decrypted secrets stay in the signer's memory session-encrypted until
  the wallet is locked or closed, and are zeroized. A seed or keys kept
  for the wizard are session-encrypted too, until the wallet is made.
- The signer and the main app zero the memory their Rust code frees.

## Multisig

- **Wizard** ("Multisig vault", its own card in New and Import), its steps
  down the side with the network below:
  - **Spending rule**: the number of keys (2 to 15, 3 to begin with) and of
    signatures needed (a majority until set by hand), what losing keys would
    mean, the network, "Advanced options" (address type, vault number) and
    "Import an existing vault".
  - **Add keys**: a card for each key, a count of those added, and Review
    only once all are there. "+ Add key" asks where the key is: a hardware
    wallet (BitBox02, Trezor, Ledger, Passport, TAPSIGNER, Tangem, Keycard
    Shell, Keycard, Coldcard, Coldcard Q; `DeviceKey`), an existing wallet, a
    key file, a cosigner's public key (`[fp/path]xpub`), a new seed or typed
    seed words (both on the signer, BIP48 m/48'/coin'/account'/script',
    `SeedKey`; each with its length, passphrase and whether it goes in its
    own key file). The hardware wallets are a list of cards as on the first
    page; after Next a dialog says how to connect the one picked and reads its
    key. Each key of an imported vault must be placed before Review: "Where is
    it?" has the same list, a key file, its seed words, and "Signs elsewhere". For an imported
    vault the steps and texts say so ("Vault setup", "Identify keys", "Where
    are your signing keys?"), and the count tells keys assigned from devices
    checked; a device that gives another key is named on its row, with "Try
    again" and "Change device". "Edit" changes a key, reads it again, copies
    it or takes it out of the vault.
  - **Review**: the rule, the network and address type, and each key's
    fingerprint; for an imported vault also whether its device was checked.
  - **Backup**: the name, then a card with "Save setup file" (to a mounted
    drive, as "Setup file on microSD" below) and "Copy descriptor", which
    turns green once it is saved to a file (copied is said apart: the
    clipboard forgets); what Create does for this vault's devices; last, what restores the vault: the
    setup file, how many signing keys, and key by key. If a new
    vault's setup was neither saved nor copied, Create asks once more: what
    losing it means, both buttons again, and "Create without it".

  Refused: two keys with one fingerprint. Warned: m = n (for a new
  vault with the rule that would allow a loss), 1 of n, several
  signer seeds in one file, a key that another open multisig has too (give
  each vault its own number).
- **Existing wallets as keys** (pipe 24, `WalletSeed`): the open wallets
  on the vault's network that can give a key are listed. One with a seed
  (its own or in a key file) is confirmed and unlocked on the signer,
  which gives the BIP48 key of that seed; the seed is copied into the
  vault's file or a new key file as chosen, one already in a key file
  stays there. A hardware wallet's is read from the device, refused if
  its fingerprint is not the wallet's. The wallet itself does not change.
  Not offered: multisig, watch-only and private-key wallets, old Electrum
  seeds; the signer refuses the other Electrum seeds too. A seed kept
  this way can only become a multisig's key and is forgotten when its
  wallet is locked or closed.
- **Import** (`multisig::parse_import`): descriptors (Sparrow, Specter,
  Nunchuk, Bitcoin Core; `/**` too), Coldcard-style setup files (Coldcard,
  Passport, Keystone) and BSMS 1.0 records (whole ones only, first address checked). A
  receive and a change descriptor are taken together, one alone or a key
  without a range is refused, and so are a setup file without a `Format`
  line (legacy P2SH to a Coldcard) and one whose `Format`, or a descriptor
  whose script, is not what its keys' prefix (Ypub, Zpub) says. Each
  key then says where it is (signs elsewhere, seed words here, a device,
  Passport included, a key file here): the wizard asks which device holds
  each. A seed must match at its own path. A device need not be connected:
  "Check now" reads it, else the signing test or the first signature
  tells. Tangem is offered only for a key its cards can sign with; a
  Keycard or TAPSIGNER picked for a key too deep for it to sign with is not
  taken, and the row says why. With no
  key here the vault can be made too; the last page says that it only
  watches.
- **Import from a drive** (`gui/src/setupfiles.rs`): "From a file…" in "Import
  an existing vault" (opened by itself when importing) lists the mounted drives (but the system's own disk and, on
  macOS, volumes the Finder hides) and, for
  the one picked, the setup files at its top, not in folders: `.txt` files
  (at most 64 KB, no links or hidden files) with any of the above in them,
  by name, size (2 of 3) and file. "Import file" takes one, "Look again"
  looks anew. Below them: that no drive or no file was found and what to
  do, or which file cannot be used and why. The app reads the drives itself,
  as it does to save the file; the signer is not involved. The name fills an
  empty wallet name (at most 40 characters).
- **Signing**: the signer adds a signature per key it holds and finalizes
  once there are enough; change is ours only if the wallet's own policy
  derives it; inputs are checked in CHECKMULTISIG order. A signature from
  a cosigner's PSBT that does not verify is left out and its input named;
  the good ones are kept (`core::device::merge`). The descriptor is
  shown at the end of the wizard and in Information. A multisig key can be
  copied to send to a cosigner.
- **On hardware wallets** (pipe 11): driver calls `key`, `sign_multisig`,
  `show_multisig_address`; `check_signatures` also checks P2WSH /
  P2SH-P2WSH signatures before any are taken. Trezor: no registration;
  `MultisigRedeemScriptType` on inputs and change (LEXICOGRAPHIC order).
  BitBox02: registered on first use (names made unique), signed with
  `force_script_config`. Ledger: wallet policy registered on first use
  (name ≤ 16 ASCII), HMAC kept by policy id in
  `<config>/Gallium/signer/ledger.json`. Coldcard: kept on it on first use
  (see "Coldcard"). The wallet file's `key_devices`
  (fingerprint → device) is set only by the signer. "Sign on Trezor [fp]"
  and "Verify on Trezor [fp]" per device key.
- **On Passport** (QR, no pipe change): the key is read with the camera
  from Passport's Manage Account → Connect Wallet → Sparrow → Multisig
  export (`hw_qr::ur::multisig_key`: a `bytes` code of Coldcard's generic
  multisig JSON, `p2wsh` / `p2wsh_p2sh` or `p2sh_p2wsh` with their
  `_deriv` paths; only a BIP48 key of the wizard's script type and
  network, at a path as deep as the key, is taken). Passport exports its
  active account: a path other than the one asked for is shown as "OTHER
  ACCOUNT" and taken only on ✓. When the wallet is made, the signer shows
  the setup file (`Policy::setup_file`) as animated `bytes` codes for
  Passport's Import from QR, then the first address as a code for its
  Verify Address. Signing: review as that key, PSBT out as animated
  `crypto-psbt` codes, signed PSBT read back, signatures checked and taken
  as for USB devices. "Verify on Passport [fp]": the address as a code for
  Verify Address. The PSBT carries no global xpubs.
- **On Keycard Shell** (QR): the same, with its own menu steps; the key
  comes as a `crypto-account` (`hw_qr::ur::multisig_key`), for mainnet
  only: on a test network it is refused before the camera opens. A
  multisig of more than 6 keys is refused before the wallet is made.
- **On Coldcard Q** (QR): the same, with its own menu steps and BBQr codes;
  the key comes from its Generic JSON export, for account 0 unless another
  is chosen there. At most 15 keys.
- **Test backup** (Wallet → Test backup…, multisig wallets;
  `Policy::differences`): a setup file on a mounted drive or a pasted
  descriptor, setup file or BSMS record is compared with the open vault: the
  rule, the address type, every public key (in any order) with its
  fingerprint and path, and the first five receiving and change addresses.
  It says that it is the same vault, or names each difference. Public keys
  only; the signer is not asked, and the keys' own backups are not tested.
- **Setup file on microSD** (Information, multisig wallets; also the
  wizard's Backup step; `setupfiles::save`): the drives
  mounted now (`gallium_harden::drives`, the system's own disk left out;
  "Look again" after inserting a card) in a list, and "Save setup file"
  writes `Policy::setup_file` as `<wallet name>.txt` (letters, digits,
  spaces, `-`, `_`, `.`; at most 40 characters; "Gallium multisig" if
  none are left) to the drive's top folder, or `<name> 2.txt` and so on
  if that name is taken: an existing file is never replaced. It holds
  public keys only. For Passport's, Coldcard's or Keystone's import
  from microSD.

## Hardware wallets

All devices are driven by the signer (USB, camera, NFC reader); the main
app knows device ids and names only (`core::types::DEVICES`: passport,
keycard-shell, keycard, bitbox02, trezor, ledger, coldcard, tapsigner, tangem). The device screen is the trust
anchor; a TAPSIGNER, a Tangem card and a Keycard have none (`core::types::has_screen`), so their wallets
offer no "Verify on …". The signer's
review and policy always come first, and every signature a device returns
is checked against the PSBT's own sighash (`core::device::check_signatures`)
for exactly the reviewed transaction before it is kept. Only signatures
covering the whole transaction are asked for or kept (sighash type `ALL`,
taproot's `DEFAULT`): a PSBT asking for another is refused before the
review (`core::device::check_sighash`).

| Device | Transport | Library |
|---|---|---|
| Foundation Passport | animated QR (BC-UR) both ways, camera on macOS, Linux and Windows | `gallium-hw-qr`, `crates/camera`, Vision (macOS) / `rxing` |
| Keycard Shell | animated QR (BC-UR) both ways, the same camera | the same |
| BitBox02 | USB HID, Noise pairing | `bitbox-api` over `gallium-usb` |
| Trezor Model One, T, Safe 3, Safe 5 | USB (raw; HID for old Model One firmware), protocol v1 | own driver |
| Trezor Safe 7 | USB or Bluetooth; THP (Noise XX) | own driver, vendored `trezor-thp` |
| Ledger Nano S Plus, X, Stax, Flex | USB HID (APDU) | `ledger_bitcoin_client` 0.8, Bitcoin app 2.x |
| Coldcard Mk4, Mk5, Q | USB HID, encrypted; files on a memory card | own driver (`gallium-hw-coldcard`) |
| Coldcard Q | animated QR (BBQr) both ways, the same camera | `gallium-hw-qr`, `crates/camera` |
| TAPSIGNER, SATSCHIP | NFC card on a USB PC/SC reader (APDU, CBOR) | own driver (`gallium-hw-cktap`) over `gallium-nfc` |
| SATSCARD (sweep only) | the same | the same |
| Tangem Wallet cards and rings | NFC card on a USB PC/SC reader | own driver (`gallium-hw-tangem`) over `gallium-nfc` |
| Keycard (applet 3.1 or later) | NFC card on a USB PC/SC reader | own driver (`gallium-hw-keycard`) over `gallium-nfc` |

Emulator suites for BitBox02, Trezor, Ledger, Coldcard, Coinkite's cards, Keycard and Keycard Shell are in
`TESTS.md` §2.

- **Crates**: `hw` (`Driver`: present, accounts,
  sign, show_address, key, multisig calls; the signing test on top of
  them, see "Wallets"; `Prompt`s; `Ui::cancelled` lets
  ✕ stop; one whole session per call on a worker thread); `usb` (HID via
  `hidapi`, on a thread of its own, raw USB via `nusb`, no libusb); `nfc` (PC/SC: readers, a card
  on one, APDUs); `hw-qr` (BC-UR, one `Profile` per QR device:
  `PASSPORT`, `KEYCARD_SHELL`); `hw-bitbox`, `hw-trezor`, `hw-ledger`, `hw-cktap`, `hw-tangem`,
  `hw-keycard`, `hw-coldcard`.
  In the signer `hw.rs` maps ids to drivers, each behind a cargo feature.
- **Devices on or off** (the app's Settings → Devices, pipe 16, and the
  signer's Settings → Devices): each device this build supports (Passport,
  Keycard Shell and each driver compiled in), the camera and NFC can be turned off.
  The app shows them as the signer has them, and a change made on the
  signer shows there at once (pipe 17); turning one off there
  applies at once, turning one on waits for ✓ on the signer ("TURN ON?
  Asked by the app"; ✕ leaves it off). The app turning the screen reader off
  waits for ✓ too. The app's Devices page also opens
  the signer's Settings window, which comes to the front (pipe 15). A device's driver is then never made (a
  running one is dropped, session and all); choosing it in the wizard,
  signing a transaction or message with it, showing an address or adding
  it to a multisig is refused ("… is turned off in the signer's Settings
  (Devices)"). The camera off is never opened or listed (the camera
  picker shows "Camera off", `--cameras` and `--camera-test` say so), so
  no QR code is read. NFC off turns off every card on a reader: the
  TAPSIGNER, Tangem and Keycard get no driver and SATSCARD reads are refused ("NFC is turned
  off in the signer's Settings (Devices)"). The
  page says what is off keeps its code in the program but never runs it.
  Bluetooth has a switch too: off, `gallium-bluetooth` is ended and
  never started, and only a Trezor on its cable is looked for. "Bluetooth
  window", beside it, shows or hides that program's window; the app turns it
  on without asking on the signer. On Linux "Screen reader" is one of the
  switches too (see "Signer (trusted side)").
  Kept in `<config>/Gallium/signer/devices-off`, one id per line (unknown
  ids ignored, files over 4 KiB not read).
- **Untested ones are said** (`core::types::untested`): the wizard marks
  Ledger, TAPSIGNER, Keycard Shell, Keycard, Coldcard and Coldcard Q
  "untested" in the list, where they come last, and its Details step warns that Gallium has only
  run with a simulated one and to try a small amount first, there and back.
  A multisig with a key on one of them gets the same warning, under
  its keys. Nothing is refused. Wallets made already show no warning.
- **What each supports**: the wizard's Details step lists it for the device
  picked: how it connects, its account types, what it can do, what the
  first time or its use needs. Seed words, private keys and watch-only have
  such a list too (where the keys are, accounts or addresses, what it can
  do).
- **PINs**: BitBox02, Ledger, Coldcard and newer Trezors on the device (the signer
  says so); Trezor Model One: scrambled on the device, a blank 3×3 grid on
  the signer (positions only).

### Foundation Passport (pipe 7)

- **Camera on macOS** (`crates/camera`): AVFoundation through `objc2`, every
  video device the system lists (built-in, USB, Desk View, Continuity
  Camera). Luma plane only; newest frame wins. QR codes read on a worker
  with Vision (`VNDetectBarcodesRequest`, better on real pictures of a
  screen), the reader used on Linux and Windows as fallback. The signer's bundle and the outermost one, the launcher's, carry `com.apple.security.device.camera` (macOS
  judges camera access by the latter); the app's does not.
- **Camera on Linux** (`crates/camera`, `linux.rs`): Video4Linux2, the
  kernel's own interface, with nothing to install: USB webcams and the
  built-in cameras that work as such. Not those that need libcamera
  (`V4L2_CAP_IO_MC`, many newer laptops): they are not listed. Of a
  camera's modes the one near 1280×720 that gives at least 15 pictures a
  second is used, raw rather than JPEG (`zune-jpeg`, `pixels.rs`); codes
  are read with `rxing` (ZXing's reader in Rust, only its QR part), from
  the picture as it is, then sharpened three ways (`reader.rs`). The system asks nobody: whoever may open the
  device files may use the camera; if not, the signer says so.
- **Camera on Windows** (`crates/camera`, `windows.rs`): Media Foundation,
  part of Windows: the cameras it lists as video capture devices. Its
  libraries are loaded when a camera is first looked for, from the system's
  folder only; where they are missing ("N" editions without the Media
  Feature Pack) opening a camera says so. Pictures are taken as the camera
  sends them (Windows' converters off), the mode chosen and the codes read
  as on Linux; of the speeds a mode comes in, the fastest up to 30 pictures
  a second. If Windows refuses the camera (its privacy settings), the
  signer says where to allow it.
- **Camera choice**: in the signer's Settings;
  `gallium-signer --cameras` lists them, `--camera-test [id]` counts
  frames and the different QR codes read in 12 seconds, and the time
  reading takes.
- **UR** (`gallium-hw-qr`): fountain-coded parts in any order, headers
  checked before allocating (≤ 20 000 parts, 4 MiB); progress counts
  fragments rebuilt. Account exports: `crypto-account`, `crypto-output`,
  `crypto-hdkey` (both tag sets) and Coldcard-layout JSON (Passport →
  Sparrow, 46 codes; Passport → Envoy, 11 codes, suggested). Keys checked
  for network, depth and origin; multisig entries skipped here (read by
  the multisig wizard, see "Multisig"). PSBTs both
  ways as `crypto-psbt`: 60-byte fragments, low error correction, 250 ms
  per code.
- **Wizard**: Hardware → Passport → "Open camera on the signer"
  (`DeviceAccounts`) → lookup and ticks → each account's first address,
  then the same address as a QR code, which Passport's Connect Wallet
  asks for next (or its Verify Address) →
  wallet with `device: "passport"`.
- **Signing**: review from the accounts' public keys
  (`device::review_accounts`), PSBT out as animated QR, signed one read
  back; only its signatures and final scripts are taken
  (`device::take_signatures`). Message signing works too.

### Keycard Shell

A device with a screen and camera that signs with a Keycard put into it.
As Passport (camera, UR, wizard, review and what is taken back), with
`KEYCARD_SHELL` in `crates/hw-qr/src/lib.rs` for what differs. Not used:
its USB port.

- **Accounts**: native and nested segwit, legacy and taproot, account 0,
  from its `crypto-account` export; on a test network from its Bitcoin
  Testnet entry. The wizard says that taproot needs a Keycard of version 4
  or later to spend; the signer cannot tell the version.
- **Signing**: at most 40 coins and 40 outputs in one transaction, refused
  before the review. It reads at most 128 codes per message: a longer PSBT
  goes in denser codes (up to 200 bytes each), and one too long for that
  without the previous transactions of its segwit coins (their signatures
  cover the amount). Room is left for its signatures. Still too long: told
  to spend fewer coins at once.
- **Change** of a nested segwit account or a multisig is shown on its
  screen as one more payment; the signer says so beside the code.
- **Messages**: `btc-sign-request` out, `btc-signature` back, matched by
  a random request id and checked against the address; not for taproot.
- **Addresses**: its Verify address finds only those of account 0 on
  mainnet; for others the signer offers no code to check, and "Verify on
  Keycard Shell" says why. A multisig's are checked in its own menu.

### BitBox02 (pipe 8)

- Wizard: plug in, turn its screen upright by a tap on its side, press
  Read, enter its password; on first use compare the pairing code on both
  screens. Reads segwit, nested and taproot accounts 0–4 (no P2PKH
  single-sig on the BitBox02).
- Signing: the PSBT needs previous transactions of non-taproot inputs
  (the builder adds them). Show address on the device too.
- Pairing kept in `<config>/Gallium/signer/bitbox02.json` (owner-only on
  Unix, no wallet keys).

### Trezor

One driver (`crates/hw-trezor`, id `trezor`) on a hand-written subset of
Trezor's protobuf messages (`proto.rs`, prost), not `trezor-client`.

- **Two wires, one set of messages**: Safe 7 speaks only THP; the others
  v1 (`?##`). The driver sends a v1 Cancel first (THP firmware answers
  "invalid protocol"). Above the wire everything is shared.
- **THP** (`thp.rs`): `vendor/trezor-thp` at trezor-firmware 92bae02,
  Noise XX (X25519, AES-GCM, SHA-256). Pairing by code entry: 6 digits
  from the Safe 7 typed on the signer, CPace (`cpace.rs`: Elligator 2,
  constant-time with `crypto-bigint`); the Trezor's commitment is checked.
  Cancelled on the Safe 7 or disconnected while the signer waits for the
  digits, the signer stops asking and says why.
  It is given the computer's name without its domain, cut to 32 bytes
  ("Gallium Signer" if there is none to use), and "Gallium" as the app: it
  asks about "Gallium on SomePC" and keeps the name with the pairing.
  The credential (no autoconnect: each later connection is confirmed on
  the device) is kept in `<config>/Gallium/signer/trezor.json`.
- **Passphrase**: on the device where possible; Model One on the signer's
  password page. A session is kept for each wallet, by master fingerprint
  (v1 `session_id`; THP a session number in the one channel, resumed on
  reconnect), so several wallets of one Trezor (standard and with
  passphrases) are open at once and each passphrase is asked once. When a
  Safe 7 does not answer on the kept channel, a new one is made and the
  sessions it moved there are used again, each once the wallet it opens
  was checked. A locked Trezor does not say whether its passphrase is on:
  it is asked again once unlocked. After reading, the wizard says whether
  the passphrase is off (this is the standard wallet; how to turn it on)
  or on (how to open another wallet). A
  passphrase that opens another wallet than the one the call is for is
  refused and asked again. Reading a new wallet or multisig key always
  opens a new session. Closing the last Gallium wallet that uses a session
  forgets it; so does the Trezor turning off. Between calls the Safe 7 is
  let go, on either way of connecting: other programs can use it.
- **USB or Bluetooth, chosen in the wizard**: a new Trezor wallet has
  "Read via USB" and "Read via Bluetooth". Only the way chosen is
  used: over USB no Bluetooth, over Bluetooth no Trezor on its cable, and
  the signer lists the Trezors nearby to pick one, those used before too.
  With Bluetooth off in Settings it says so. Everything else (signing,
  showing an address, a multisig key) finds the Trezor as follows.
- **Safe 7 over Bluetooth** (`air.rs`; `gallium-bluetooth`): with no
  Trezor plugged in, the signer asks to choose: "Pair via cable" (Model
  One, T, Safe 3, Safe 5, Safe 7) or "Pair via Bluetooth" (Safe 7); before
  that Bluetooth is not touched (macOS asks for permission at the first
  search). It then lists the Trezors nearby to click one, as they come; one
  heard to say so is marked "Ready to pair", or that its list of paired
  computers is full (on Linux not one the computer is paired with); ✕
  stops. A blue light blinks at the right of the signer's page title
  while Bluetooth is used, where NFC has its green one. The first time, macOS and the Safe 7 ask to be
  paired (the same code on both; on Linux and Windows the signer shows the
  computer's code, big, and ✓ says that the Safe 7 shows it too: both have to be
  confirmed, on Linux within 30 seconds, which is BlueZ's limit), then the 6 digits above are typed on the
  signer as over USB. Its name is kept with that pairing, and a Trezor of
  that name is connected to without asking from then on; others are offered
  if it does not show up in 4 seconds. A cable plugged in meanwhile goes
  first. The signer says why nothing can be found (Bluetooth off, not
  allowed), and when a Trezor picked cannot be connected to, that its list
  of paired computers is full, or to start pairing in its menu if the
  computer is new to it. It is disconnected, and `gallium-bluetooth` ended, after every
  call; the encrypted channel and the open wallets last until the next. If
  the Safe 7 acknowledges the signer's first question on a channel kept but
  does not answer it within 2 seconds, or sends nothing at all for 5 (60 on
  a channel kept, as it may be asleep; ✕ stops the wait), the signer
  connects anew: with a new channel in place of the kept one, and once more
  if that stays silent too, before it says so. If the Safe 7 has
  forgotten the computer but not the other way round, the signer says to
  remove it in the computer's Bluetooth settings too. On macOS, one that
  has not let the computer have its packets for two minutes is said not to
  be paired, with macOS's own reason. On Linux, when a
  connection breaks while another program looks for Bluetooth devices, as
  the desktop's Bluetooth settings do while open, the signer says so and to
  close them; when it breaks otherwise, it says to close them if open.
- **A locked Safe 7** (USB and Bluetooth): the signer says to unlock it, the
  Trezor opens its PIN screen itself, and nothing is sent to it until the
  PIN is in. A PIN screen the user opened before that starts over.
- **Bluetooth window** (`crates/bluetooth`): while Bluetooth is used,
  a small window in the signer's colors and width, a fifth of its height,
  in the top right corner of the screen and movable (on Linux as an X11
  window, through Xwayland on Wayland; without that where the desktop puts
  it; on Windows cut to its shape, as the signer's, and not in the taskbar). It shows what is
  connected (else what it is doing: looking, connecting) with a blue light
  that blinks with every packet, and is not given the keyboard when it opens
  (on Wayland without Xwayland the desktop may give it). ✕ closes
  every connection at once and ends the program; what the signer was doing
  with the device stops, saying so. Shown unless turned off in Settings →
  Devices (app or signer); a change applies the next time Bluetooth starts.
- **What it is doing**: while the signer talks to a Trezor it lists the
  steps, ✓ those done and ▸ the one going on ("Starting Bluetooth",
  "Resuming the encrypted channel", "Opening the wallet", "Reading its
  accounts", …; the last seven).
- **Firmware**: its version is read on every connection. Before 1.13.0
  (Model One) and 2.8.7 (the others) it cannot sort a multisig's keys
  (`pubkeys_order`), so the keys are sent already sorted for each address;
  the signer then says the firmware is old and to update it with Trezor
  Suite (after reading accounts or a multisig key, after the signing
  test, and with any error).
- **Accounts**: legacy, nested, segwit, taproot (where the firmware has
  it), xpub/tpub forced. **Signing** via `SignTx` (inputs by path, change
  by path, previous transactions from `non_witness_utxo`). Show address
  and message signing (legacy, nested, segwit).

### TAPSIGNER and SATSCARD

`crates/hw-cktap` (id `tapsigner`): Coinkite's Tap protocol written from
Coinkite's `protocol.md` (applet `f0 "CoinkiteCARDv1"`, one APDU `00 CB`
carrying a CBOR map each way), over `crates/nfc`.

- **Reader**: `crates/nfc` binds PC/SC itself (`nfc/src/sys.rs`): the
  PCSC framework on macOS and WinSCard on Windows are linked;
  `libpcsclite.so.1` on Linux is loaded at run time, so the signer starts
  without it and NFC reports it missing. On macOS the signer carries
  the `com.apple.security.smartcard` entitlement
  (`packaging/macos/signer.entitlements`): its sandbox would otherwise
  hide every reader from it. A sandboxed signer without it does not use
  PC/SC at all and says why ("this Gallium Signer lacks macOS's smart
  card entitlement…"). The signer waits for a card
  ("Plug in a reader", "No card service" when pcscd is not running on
  Linux, "Hold
  … on the reader"), polling the readers every 200 ms: each new card is
  connected in a PC/SC transaction and passed over if it is not the
  kind asked for (it is left alone until it leaves, and then the signer
  asks for the right card again). Security keys on USB, such as a
  YubiKey, are to the system readers with a card always in them: they
  are passed over without a word (told by the ATR, which is not a
  contactless reader's). Of a card on the reader the signer says what it
  is ("The card on the reader
  is a SATSCARD" / "not a Coinkite card" / "a card that does not answer
  as Coinkite's do") and asks for the right one. While it looks for the
  card and while it reads it (also right after a code is typed, and
  while it names a card of the wrong kind), a green light blinks three
  times a second at the right of the signer's page title. A
  card taken off too soon ends the call ("hold
  it there until the signer is done, and try again"). `gallium-signer
  --nfc` lists the readers, the ATR of each card, and names Coinkite
  cards (product, ident, firmware, slot or path; for a card whose ATR
  says Coinkite but which cannot be read, why), Tangem cards and Keycards (applet version, whether set up);
  any other card is "not a card Gallium knows"). `gallium-signer --tangem`
  reads each Tangem card on a reader more closely, changing nothing: its
  settings, whether it derives keys and whether codes are set; then, with
  the access code asked on the terminal if one is set, each wallet, the
  m/84'/0'/0' key and which of twelve paths it derives.
  Tangem as a hardware wallet: see "Tangem" below.
- **Checks** on every card: its status (protocol 1; versions and
  addresses shown printable and cut), its certificate chain from its own
  key to Coinkite's factory root (`card::FACTORY_ROOT`, after it signs
  our nonce; a SATSCARD's sealed slot key included), each signature over
  our nonces, keys on the curve. The code (CVC, 6 to 32 digits) is typed
  on the signer (`Ask::CardCode`) and sent masked (ECDH with the card's
  key; a fresh ephemeral key each command); a wrong one is asked again,
  and the card's waits after too many are sat out with `wait` ("WAIT n
  s").
- **TAPSIGNER and SATSCHIP** as a hardware wallet (New / Import →
  Hardware wallet, multisig key "TAPSIGNER (NFC)"): accounts of native
  and nested segwit (taproot is left out: the card signs ECDSA only),
  each account key and its parent derived on the card, which proves it
  holds them; the master fingerprint from the card's master key. A card
  without a key yet is refused ("set it up first (and keep its
  backup)"). **Signing**: for each input with a `bip32_derivation` of the
  card's fingerprint, the sighash its script needs, signed under the
  key's path (hardened part derived once per account, at most two normal
  steps after); a signature by another key than the PSBT names is
  refused, and all are checked against the PSBT. Messages are signed the
  same way (the recovery id found from the card's key). Multisig
  signing as single-key. No screen: showing an address on it is refused.
- **SATSCARD** (`Satscard`): read without the code (every slot; the
  active slot's address checked against the card's signature and against
  its chain code by `derive`), then for a sweep: unseal the active slot
  (its key must give the slot's key read before) and the keys of every
  unsealed slot (`dump` with the code). See "Wallets" → "Sweep a
  SATSCARD".

### Tangem

`crates/hw-tangem` (id `tangem`): own code over `crates/nfc`; the source
of each protocol fact is in `crates/hw-tangem/SOURCES.md`. New / Import →
Hardware wallet → Tangem, multisig key "Tangem (NFC)".

- **Opening the card**: the signer waits for a card on a reader; other
  cards are named and passed over ("not a Tangem card"). A card is refused,
  with the reason, if its firmware is before 4.39 (it cannot derive keys),
  if it was made without deriving keys, or if it signs only with its
  issuer's consent. There is no newest firmware. The card's first wallet on
  secp256k1 that derives keys is used, known by its master fingerprint, so
  any card of a backup set opens the same wallet; a card without one is
  refused ("make one in Tangem's app first"), and so is a card that holds
  another wallet than the one signed for.
- **Codes**: an access code the owner set is typed on the signer, and a
  passcode, if the card says one is set, before the first signature. A
  wrong one is asked again and not sent twice; an empty one is not sent.
  Both go to the card only inside its strongest encryption. The card's
  security delays are sat out with the seconds shown; ✕ stops.
- **Accounts**: native and nested segwit and legacy (no taproot).
- **Multisig keys** are at m/87'/coin'/account' (BIP87), one step short of
  BIP48, as the cards derive at most five steps and sign two below the key
  (`multisig::device_path`). The card must also give the first address key
  below it, equal to the one worked out from the xpub, or it is refused.
- **Signing**: every key is derived on the card and must be the one the
  PSBT names before anything is signed; up to ten inputs of one key go in
  one command. Each signature is made low-S and verified, and the PSBT is
  changed only when all are good. Messages are signed the same way.
- No screen: showing an address on it is refused.

### Keycard

`crates/hw-keycard` (id `keycard`): own code over `crates/nfc`; the source
of each protocol fact is in `crates/hw-keycard/SOURCES.md`. New / Import →
Hardware wallet → Keycard, multisig key "Keycard (NFC)". (Keycard Shell,
which signs with such a card, is above.)

- **Opening the card**: the signer waits for a card on a reader; other
  cards are named and passed over ("not a Keycard"). Refused, with the
  reason: a card that is not genuine (its certificate not signed by
  Keycard's key, or not its own), an applet before 3.1 (it gives no
  extended public keys), a card not set up or without a key (that is done
  on a Keycard Shell or in another wallet), one holding keys of another
  network, one blocked, and one with a pairing password of its own.
- **Version 3 cards** (3.1, 3.2) cannot prove that the card taking the PIN
  is the genuine one that was checked. They are refused before any PIN,
  unless accepted in the signer's Settings → Device quirks ("Version 3
  Keycards", off at first; turning it on takes ✓ on the signer, turning it
  off none; the app neither sees nor sets it). Accepted, every PIN page
  warns of it. Kept in `<config>/Gallium/signer/device-quirks`.
- **PIN**: six digits typed on the signer, which shows the tries left
  where the card tells them: from the start on version 4, after a wrong one
  before. The card blocks itself when they are used up; unblocking it is
  not in Gallium. The PIN goes to the card only inside its encrypted
  channel. A second PIN, if the card has one, opens other keys with the
  same master fingerprint: a wallet read with one PIN cannot be signed for
  with the other ("was the wallet made with another PIN?").
- **Applet 3.1** keeps a place for each program paired with it (100 in
  all). Gallium takes one per session and gives it back once the PIN is
  right; a session ended before that leaves its place taken. Later versions
  pair for the session only.
- **Accounts**: native and nested segwit and legacy; taproot from applet
  4.0 on.
- **Multisig keys** at the BIP48 path. A key more than eight steps deep is
  refused, as the card derives ten at most; the wizard does not take a
  Keycard for an imported key that deep.
- **Signing**: one command per input; the key derived on the card must be
  the one the PSBT names and each signature verify, and the PSBT is changed
  only when all are good. Taproot outputs with scripts are refused. Messages
  are signed the same way (not for taproot).
- No screen: showing an address on it is refused.

### Ledger

`crates/hw-ledger` (id `ledger`), Ledger's `ledger_bitcoin_client`
(synchronous, paranoid address checks) over our own HID framing.

- Waits until the device is unlocked and "Bitcoin" (or "Bitcoin Test")
  is open. Accounts as the app's default wallet policies (nothing
  registered). Signs once per account the inputs come from; mixing
  accounts makes the app warn about "external inputs". Show address and
  message signing (legacy, nested, segwit).
- **Demo mode with the emulator** (demo builds only, see "Demo mode"):
  `make ledger-emulator`, then `gallium-launcher --demo --ledger-emulator 9999`;
  the signer's sandbox allows TCP to 127.0.0.1:9999 only (macOS); wallets
  from it are demo wallets and get two demo payments per account. The
  emulator's TCP link (`gallium-hw-ledger` feature `emulator`) and the
  sandbox exception (`gallium-harden` feature `emulator`) are not in
  release builds.

### Coldcard

`crates/hw-coldcard` (id `coldcard`): the Mk4, Mk5 and Q over USB, own code
over `crates/usb`; the source of each protocol fact is in
`crates/hw-coldcard/SOURCES.md`. New / Import → Hardware wallet → Coldcard,
multisig key "Coldcard (USB, file)". Its memory card does for accounts,
multisig keys and transactions. A Q without a cable: "Coldcard Q". Not
by NFC.

- **Connecting**: a Coldcard's USB is off when new and there only after its
  PIN; the wizard and the signer say where it is turned on (Settings →
  Hardware On/Off → USB Port). Each call agrees on a new key, and the
  Coldcard's master key must sign it. Refused, with the reason: one without
  a wallet, one set to another network, one with another wallet open than
  the one asked for (a passphrase is entered on it), and one that another
  program has to itself until it restarts.
- **By memory card**: "Read its file from a memory card" in the wizard
  takes the accounts from the Coldcard's Generic JSON exports
  (Advanced/Tools → Export Wallet) at the top of any drive: a file for each
  account number, all of one wallet (`gui/src/setupfiles.rs`; at most 64 KB
  each and 20 of them). The app finds them and the signer reads them; each
  account's first address is shown on the signer to compare, as for every
  device's new wallet, and the signer says that the keys came from a file
  the app gave. A multisig's key is read over USB with
  "Read key", or from such a file with "From its card". Transactions: "Sending", "Files on a drive".
  Messages, addresses on its screen and the signing test need USB; a
  multisig is given to it with the setup file ("Multisig").
- **Accounts**: native and nested segwit and legacy. No taproot: its
  firmware does not sign for it, and a `bip86` section of its export is
  left out.
- **Signing**: the transaction is shown and approved on the Coldcard, which
  returns signatures only; the PSBT is changed when they are all good.
  Transactions over 2 MB are refused. Its own limits hold, and what it says
  is shown: by default it refuses a fee above 10 %.
- **Addresses** are shown until put away on its screen.
- **Messages**: one line of 2 to 240 plain English characters, not more than
  two spaces in a row, none at either end; others are refused before they
  are sent.
- **Multisig**: up to 15 keys, no two of the same wallet. The multisig is
  given to the Coldcard to keep the first time, and checked there; its name
  is cut to 15 characters and gets four more that go with its keys, as a
  Coldcard does not keep two of one name. Whether it has it is asked by
  the number of keys and their fingerprints, all it can tell; where it turns
  out to be another one with the same people, it is given this one too.

### Coldcard Q

A Q by QR codes only (id `coldcard-q`), an entry of its own in the list: a
wallet made as "Coldcard" signs over USB or by files, one made as "Coldcard
Q" by codes. As Passport (camera, wizard, review), with `COLDCARD_Q` in
`crates/hw-qr/src/lib.rs` for what differs.

- **Codes**: BBQr (`hw-qr/src/bbqr.rs`): parts in any order, all but the
  last of one length, hex, Base32 or compressed, at most 4 MiB. Gallium's
  hold 100 bytes each, up to 200 in a long transaction; one too long for
  1295 of them (259 KB, without the previous transactions of its segwit
  coins) is refused before the review. A single code of plain text is read
  too.
- **Accounts**: native and nested segwit and legacy, of the one account
  number exported (0 unless another is chosen on the Q).
- **Signing**: it answers with the finished transaction, or in a multisig
  that needs more keys with the PSBT; the signer checks a finished one's
  signatures against the transaction reviewed (`hw_qr::signed`). Fees above
  10 % it refuses by default.
- **Messages**: the same texts as over USB.
- **Addresses**: scanned with its QR key; it looks for them once 1 is
  pressed.

## Message signing

Sign / verify message (Tools; Close clears the window, and a signature
coming later is not shown), on the signer: legacy "Bitcoin Signed
Message" with BIP-137 headers for P2PKH, nested and native segwit;
verification accepts the Electrum/Trezor segwit convention. Works with
the software signer, Passport, Keycard Shell, BitBox02, Trezor, Ledger, Coldcard, Coldcard Q, TAPSIGNER, Tangem and Keycard (no taproot without BIP-322).

## Demo mode

Demo builds only (cargo feature `demo`: `make demo`, or `make macos
DEMO=1` and the same for Linux and Windows); release builds (`make
macos`, `make macos-dmg`, `make linux`, `make windows`) have neither `--demo`
nor `--ledger-emulator`, and `make macos-dmg` refuses `DEMO`. `--demo`:
`DemoChain` implements `ChainSource`; keys and signing are real,
only the chain is simulated (mainnet-format addresses, red DEMO banner,
nothing broadcast). File → New demo wallet…. `demo::generate_history`
fills large histories for screenshots and benchmarks. The screenshot
tool (`make shots`: `gallium --screenshot DIR` and `gallium-signer
--screenshot DIR` render every window headlessly) drives the simulated
chain directly; there is no demo controls window. The addresses and
address QR codes in its pictures are altered to fail their checksum
(`bc1qdem0…`, `1Dem0…`), so no wallet can pay them (`fmt::shown`; other
builds show addresses unchanged). `gallium-signer
--preview` shows the signer's look.

## Build and release

Everything builds in Docker (`make`, see the Makefile header; steps in
`packaging/build/`): plain `make` builds every platform, `make macos`,
`make linux` and `make windows` one each. macOS is cross-compiled with zig and the macOS SDK
and signed on the Mac, inside out, with the hardened runtime: ad hoc by
default; with `SIGN_IDENTITY="Developer ID Application: …"` for any Mac
(secure timestamp); with `NOTARY_PROFILE=<profile>` also notarized and
stapled. The build ends with the `--self-check` of the app, the signer and
`gallium-bluetooth`; `make macos-wall` tries out the sandboxes of the app and the signer. Linux and
Windows builds write `SHA256SUMS`. Linux loads fontconfig at run time.
The Linux folders also hold a `.desktop` file and an SVG icon for each of
the three programs with windows (`packaging/linux/`; how to put them in the desktop's
menu is in `org.gallium.wallet.desktop`), and the windows and
notifications carry their names, so a desktop that has them shows the
right icon. The Windows programs have their icons built in
(`packaging/windows/`). They have no console: what `--help` and the
signer's options print goes to the command line they were started from (or
where it is redirected), `--help` without either to a message box, and an
error that keeps Gallium or its signer from starting or stops Gallium
always to a message box too (`crates/harden/src/say.rs`).

**Linux packages** (`packaging/build/linux-package.sh`): `make linux-deb`
(Debian, Ubuntu) and `make linux-rpm` (Fedora, openSUSE) build for Linux,
then pack both processors' programs into `dist/` as `gallium-wallet`.
Installed are the four programs (`/usr/bin`), the menu entry and icons, and
udev rules that let the user at the computer use the USB hardware wallets
Gallium has drivers for (`packaging/linux/70-gallium.rules`; without a
package nothing sets these up). The card reader service (pcscd) is
recommended, not required. The license, the developer and the website are
in the package and in an AppStream file for software centers, which also
links to screenshots on the website and has the version's date and what is
new in it (from `site.json`). Both
also install an AppArmor profile for each of the four programs
(`packaging/linux/apparmor/`, to `/etc/apparmor.d/`), loaded on
installation where AppArmor is on (elsewhere the files are not used) and
unloaded on removal: what they do
not list is refused (`ARCHITECTURE.md` §3), and changes of the user's own
go into `/etc/apparmor.d/local/gallium`, `gallium-launcher`,
`gallium-signer` and `gallium-bluetooth`. Both install
an SELinux policy too (`packaging/linux/selinux/gallium.cil`, to
`/usr/share/selinux/packages/`), added on installation where the system has
SELinux and its tools, and removed with the package; each user's Gallium
folder is labelled then. What it does not list is refused. A home folder on
NFS is not covered, and with an account of systemd-homed the signer does not
find its folder. It is made for the "targeted" policy (Fedora,
AlmaLinux, openSUSE); where it does not load, the installation says so and
Gallium runs without it. The
packages are not signed. `ARCHS=x86_64` (or `aarch64`) builds for one
processor only, `PKG=2` numbers the package `<version>-2`. `make linux-snap`
and `make linux-flatpak` only say that they are not made yet.

**Third-party projects**: `packaging/build/third-party.sh`, run by hand, writes `THIRD-PARTY.md`: every
open source project built into the programs, with its version, license,
address and the systems it is used on, linked to its license texts in
`licenses/<project>.txt` (it adds the missing ones a project ships; the
others were taken from the projects' repositories by hand). Also listed: the font, the
word lists of SLIP-39 and of Electrum's old seeds, Trezor's message
definitions, and Tangem's SDK, Keycard's applet and the firmware of Keycard Shell and Coldcard, of which only protocol facts are used. It lists only; no build or check
looks at the file.

**Reproducible builds**: two builds of one commit are the same, byte for
byte, on build machines with the same kind of processor (x86-64 or ARM;
between the two kinds the programs differ, as cargo mixes the build
machine's own target into names inside them): the build runs in the image pinned by digest
(`Dockerfile`) with the toolchain pinned (`rust-toolchain.toml`) and
every dependency locked (`--locked`), at the same paths (`/src`,
`/target`); the macOS and Windows icons are kept made (`packaging/macos/*.icns`,
`packaging/windows/*.ico`; `make icons` remakes them), so no tool the image installs reaches a
release. The one field each linker fills from chance or the clock is set
from the file's own content right after linking
(`packaging/build/repro.pl fix`): the macOS binaries' build UUID and the
Windows programs' link stamp. The macOS build writes
`dist/Gallium.app.sha256`, the app's manifest: each file's SHA-256 with
code signatures left out (a Mach-O file hashed up to its signature, the
fields signing sets zeroed; `_CodeSignature/` and `CodeResources`
skipped), so an unsigned, ad hoc, Developer ID or notarized copy of one
build has the same manifest; `make macos-dmg` keeps it as
`dist/Gallium-<version>.app.sha256`. `make verify BUILD=<Gallium.app, a
.dmg or a build folder> [AGAINST=…]` compares it with your own build of
the same commit (by default `dist/Gallium.app` or `dist/<folder>`; a .dmg
is mounted read-only; Perl only). `make repro-check [REV=HEAD]` builds a
commit twice from nothing (fresh target volumes, its own copies of the
tree in `target/repro/`) for every platform and compares every file.

**Build container** (`packaging/build/common.sh`): before the image is
there, the build says that it is being prepared (a big download). In the
container it raises the soft limit on open files to 65536, or to the hard
limit if that is lower, as linking a program opens over a thousand files.

**Review packet** (`make review [BASE=<commit>] [REV=<commit>]`,
`packaging/build/review.sh`, on the host, git alone): for checking what
changed since a baseline (default: the last tag) up to a commit (default:
`HEAD`). `target/review/packet.md` has both hashes, the changed source files,
the Rust tests added, modified and removed, the other test files changed,
and the issues of `SECURITY.md`, `CODE.md` and `BITCOIN.md` removed, changed
or added, with their text, also those logged and removed in between.
`target/review/verify.md` is a blank report with one entry per such issue.
Uncommitted changes are left out, and said to be.

**Backup check** (`make backup-check`): Gallium's backup text and restore
list tried against Bitcoin Core on regtest, in a container without a network
(`TESTS.md` §1).

**Payments check** (`make payments-check`): replaced, dropped, reorganised and
never-answered payments, and the explorer's lookups, tried with Bitcoin Core
and electrs on regtest, in a container without a network (`TESTS.md` §1).

**Known checksums of a release** (`packaging/build/release-sums.sh`):
`checksums/<version>-x86.sha256` and `checksums/<version>-arm.sha256`, one
per kind of build machine, each with the manifests of all five builds
(macOS, Linux and Windows) and of what goes into the four Linux packages,
and the commit that was built.
`make verify-release [V=X.Y.Z] [ONLY="linux"]` exports the tag, builds it
from nothing with the tag's own build scripts, and compares every file with
the list for the processor of its build container; it refuses a list that
is not of the commit the tag was made from. That commit is the last one that changed
anything outside `checksums/`: a release is built before it has its tag, the
lists are committed on top, and the tag is on that commit, so it holds its
own lists.
`make release-sums` builds that commit and writes the list, and compares
instead when there is one. `make tag` (`packaging/build/version.sh`) makes
the tag, locally; it refuses if a list is missing, if anything but
`checksums/` changed since the build, or if anything is not committed.

**Checked while packing** (`packaging/build/known.sh`): `make linux-deb`,
`make linux-rpm`, `make macos-dmg` and `make windows` print each file that
goes into the package or disk image, or is in the Windows build folders, and
whether it is as in the known checksums of the
release that is checked out: "ok", "DIFFERS" (with both checksums), "NOT IN
THE LIST" or "MISSING". For the packages that includes the scripts they run
when installed and what they depend on (`DEBIAN/…`, `gallium-wallet.spec`);
the app is compared with its signatures left out. If anything is not as
known, it stops before packing and leaves no package or image (a
Windows folder is removed); `ANYWAY=1` makes it all the same. The list is read from the
tag that is checked out. Away from a release's tag, without a list for it, or
in a clone without its history, each file is printed as "not compared", with the
reason, and packed.

Releases: `make macos-dmg` packs `dist/Gallium-<version>.dmg`. The version lives
in `Cargo.toml` only (`make version [V=X.Y.Z]`). A notarized image needs a
clean tree and is of the version that is checked out; no build changes the
version, commits or tags. The date in the Linux packages is
that of the commit that was built, not of the lists after it.

**Website** (`make site [OUT=dir]`, default `../gallium-wallet.github.io`;
`site/generate.py`, Python standard library only, on the host): a static
page for GitHub Pages from `docs/site.json` (how it works: the separate
programs in screenshots, with arrows for what goes from one to the next; the devices that ran on real hardware in a card near the top, those that did not yet below them as untested; features, protections, platforms, screenshots in groups, new ones marked, and what is new, each item citing
the doc heading it comes from), the templates in `site/templates/` and
styles in `site/assets/`. Read from the docs as they are: runs on real
devices (`HARDWARE.md`, rows whose result is "works", matched by device
name), emulator suites (`TESTS.md` §2), open security issues
(`SECURITY.md`) and what the trust model accepts (`ARCHITECTURE.md` §8).
Items marked `"since": "next"` show as the next release;
`make version V=X.Y.Z` marks them with the version it sets. No build is offered for download
unless `publish_builds` in `site.json` is `true` (it is `false`): the page
says how to build Gallium from the repository instead. With it, the
latest tagged release's `dist/Gallium-<version>.dmg` is copied into the
site with its SHA-256 (or linked from `download_url`). Nothing is written if a cited heading,
screenshot or version is missing; OUT must lie outside the repository
and is replaced except `.git`, `.github`, `CNAME`, `README.md` and
`LICENSE`, and only if it is empty or made by `make site` before.
**Demo page** (`demo.html`, linked from the site; `site/demo/`): a
simulation in JavaScript of Gallium beside its signer, not the programs
themselves, with a made-up wallet and nothing sent anywhere (it says so).
Opening the wallet with its password on the signer, history, sending (three
example recipients only) with the preview, the coin picker, review, hold ✓ and broadcast, receiving with
"Show on Gallium Signer", addresses and coins in lists that sort (freeze,
assign, spend chosen ones), compartments (also new ones), the
signer's policy, approvals and skins; a list of things to try, what the two
programs tell each other, incoming payments and blocks at a click, and
"Pretend Gallium is hacked", where the app gives the signer a thief's
address and the signer shows it. Every address in it fails its checksum, so
no wallet can pay one (`model.js`, `fake`). The programs' own texts are in
`texts.json`, and nothing is written if one no longer stands in the source
file it names.
The same run writes the repository's `README.md` from the same data
(template `site/templates/README.md`): the website's address and its
history screenshot, the features by area, the protections, the count of
open security issues by severity, the hardware wallets with their last
real-device run and emulator suite, the platforms, the build commands and
the license.
