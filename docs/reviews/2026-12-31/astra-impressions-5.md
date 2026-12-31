# Wallet Information: Passport and a 2-of-3 vault — Astra’s fifth impressions

**31 December 2026 · Design feedback for discussion.** I reviewed twelve screenshots supplied by the author and had previously read the presentation code in `crates/gui/ui/information.slint` and `crates/gui/src/app/info.rs`. The first six images show a Passport signing test and wallet information; the next six show a vault with a Trezor, a Tangem and a separate key file. The signing test covers most of the Passport Overview, so my assessment of the full Overview is for the vault. I did not run Gallium, connect devices, inspect wallet files or try the exports. I’ve omitted addresses, public keys, fingerprints and other wallet identifiers. Suggested wording and layouts below are proposals.

The best part of seeing these two wallets side by side is how little a Passport owner would have to relearn on moving to multisig. The same five sidebar entries answer familiar questions. Backup grows from a short list to a recovery plan for three keys. Electrum export grows from one public key to a guided procedure for three cosigners. The owner can still find both in the same places.

I would keep the overall structure. The biggest improvements since [my fourth impressions](astra-impressions-4.md) are the explicit explanation of what someone can do with the wallet file, the readable account policy and the help Gallium now gives someone moving to another application.

## Visual design

The light grey background, white cards, blue device icons and restrained use of amber and green make the pages easy to scan. The sidebar selection is clear even with the longer **Export to other wallets** label. Bold headings separate tasks, and monospaced text helps me pick out technical values.

The cards work particularly well because Gallium uses them selectively. A signing key has an identity I want to recognize across several pages. An export destination is something I can choose. Plain aligned fields work well for the connection and wallet settings in Details. I would keep those distinctions.

## Signing test: what should I approve? (image 1)

The opening sentence answers my first question: the payment is simulated and no bitcoin moves. The Passport card puts **Test** beside the device identity. Expanding **How the test works** explains the simulated input, what happens to the signature and the limit of the test. I especially like the explicit reminder that restoring a key from backup remains untested.

The instruction I would give more prominence is the one I need while holding the device. The amount and fee are currently buried in a paragraph. Asking someone to approve a screen that looks like a real payment deserves a short, visible checklist beside the test action. For the example shown:

> **What to expect on your Passport**
>
> Payment: To yourself  
> Amount: **1 sat (0.00000001 BTC)**  
> Network fee: **0 sat**  
> Requests: One per account
>
> **Decline if the payment details differ.**

Check the wording against what each device actually displays. Some may omit a field or present a self-payment differently. For one device, I would shorten the heading to **Test your Passport signing key**. Keep the wallet name and plural heading when choosing among several keys.

I would also simplify the expanded explanation:

| Field | Suggested wording |
|---|---|
| Payment | A simulated payment back to this wallet using a nonexistent coin. It cannot be sent. |
| Signature | Gallium Signer verifies the signature and discards it. |
| Not tested | Whether you can restore the signing key from its backup. |

## Backup: what would I need on a new computer? (images 2 and 8)

### Passport

The short list covers the device or its recovery backup, the optional passphrase, the account type and derivation path. The sentence explaining that the backup does not contain the passphrase is particularly valuable. Someone could restore the seed, see an unfamiliar empty wallet and fear their bitcoin had disappeared.

I would reuse the device card from multisig Backup here. Put the Passport identity, fingerprint and recovery instructions together. Give **Account configuration** its own lines for the script type and derivation path, with a copy action. This would also work for a device with several accounts. Keep **Keep your wallet records** as a separate section.

### Multisig

The three numbered sections work very well in the rendered page.

1. **Recreate your vault.** The removable drive and primary **Save setup file** action are easy to find. The explanation that an existing file will never be replaced is reassuring. The descriptor, comparison action and dated result sit together. Keep the reminder that another copy needs its own test.
2. **Recover the signing keys.** The cards identify the same three keys I saw on Overview. Each tells me what to preserve. The Trezor mentions the optional passphrase, the Tangem accounts for a set of cards and the possibility of having no recovery words, and the key file distinguishes its password from the seed and any passphrase.
3. **Keep your wallet records.** Labels, compartments and frozen coin settings deserve their own section. They record decisions about privacy and spending that matter even after recovering access to the bitcoin.

I would add one sentence about redundancy. A person who reads “any two” may conclude that keeping backups of only two keys preserves the protection they wanted from a 2-of-3 vault.

| Rule | Suggested recovery guidance |
|---|---|
| 2 of 2 | Both keys are essential. Permanently losing either signing key prevents spending. |
| 2 of 3 | Keep backups of all three keys. You need any two to spend. Losing access to one leaves no spare key. |
| 3 of 5 | You need any three signing keys to spend. With the vault setup, you can lose access to two keys and still recover the vault. |

Two small wording changes would help. **Keep your vault setup. Signing-key backups alone may be insufficient to reconstruct the vault** leaves room for someone who knows the complete policy and derivation details. **Setup matched this vault on [date]. Another copy needs its own test** makes the comparison result easier to scan.

## Accounts: bring the Passport presentation up to the multisig standard (images 3 and 9)

The multisig page is an excellent technical inspection view. The spending rule, script type and BIP67 ordering are visible together. Each device has a recognizable icon, its own derivation path, a monospaced fingerprint and a **Copy key** action. The differing paths stand out immediately. I can copy the descriptor while it is collapsed or expand it to inspect the serialization.

On the Passport page the complete extended public key dominates the account description. This is the clearest remaining visual inconsistency between the two wallets. I would use the same card design for an ordinary account:

```text
Passport · Native SegWit (P2WPKH)

Account              [number]
Fingerprint          [fingerprint]
Derivation path      [account path]

Addresses derived    40 receiving · 81 change

▸ Extended public key                         [Copy key]
```

Repeat the card for each account. This gives the eye a clear boundary between accounts and reduces accidental exposure of extended public keys during screen sharing. If the address counts need explanation, add **Includes addresses that have never received bitcoin**.

I would distinguish an extended account public key from a single public key in the privacy explanation. For multisig, I would use: **Public keys cannot authorize payments. Sharing the complete descriptor can reveal your vault’s balance and history. An individual cosigner’s public key may also reveal private information.**

## Export to other wallets: choose the destination (images 4 and 10)

**Where do you want to use this wallet?** is exactly the right opening question. A person can recognize the application they intend to use before learning which format it expects. The Passport screenshot shows three destinations. The vault offers eight, with **All formats in one text** available under a disclosure in both cases. I would preserve that complete export for experienced users.

For the longer list I would add two headings:

- **Wallet applications:** Sparrow Wallet, Electrum, Bitcoin Core, Specter and Nunchuk.
- **Register on a hardware wallet:** Coldcard, Passport and Keystone.

Reconstructing a public wallet in an application and registering a policy on a signing device are different tasks. The headings would make that clear at a glance. Keep the individual cards. Keystone currently has the generic wallet icon; a device icon would help it read as part of the hardware group. Distinct application icons are optional if suitable assets are available.

I would shorten the secondary lines to **Output descriptor**, **Master public key**, **`importdescriptors` command**, **Cosigner public keys and spending rule**, and **Register the vault using a setup file**. The disclosure could simply say **All export formats**.

These destinations are the choices shown in the screenshots. I have no independent evidence here of successful imports or spending with these applications and devices.

## Electrum: explain the result before the first step (images 5 and 11)

This is my favourite change. The numbered instructions take someone from creating the right wallet in Electrum through copying the required material to checking the result. The multisig version explains the cosigner count and threshold in the first step. **All destinations** gives a clear route back.

The most important addition would be a sentence about what importing public keys gives the owner. Someone following these instructions could reasonably believe they had finished migrating their ability to spend. For the Passport procedure I would put this immediately above the steps:

> **This creates a watch-only wallet in Electrum.** You can inspect balances and transactions. Signing requires a separately configured signing method.

For multisig:

> **This imports your public vault configuration.** You can inspect the vault and prepare transactions. Spending still requires the necessary signing keys.

Check the exact instructions against the target version and the supported signing workflow. Reproducing addresses, discovering historical transactions and completing a payment are separate checks.

### Keep track of cosigners while switching applications

The three headings and Copy buttons are distinguishable. I would reuse the key cards from Accounts to make it even easier to resume after switching windows. Each would show the device, fingerprint, complete Electrum public key and **Copy key**. A neutral **Copied once · Copy again** indication could last for the current export session. It would record only the copy action. Gallium cannot infer whether Electrum accepted the key.

### Compare the addresses

The three indexed receiving addresses, individual copy and QR actions, and separate change disclosure make this a practical migration check. I would label the disclosure **Compare change addresses too**. The receiving branch can look right while the change branch still needs checking.

I would replace the introductory paragraph with:

> Compare the first receiving addresses with the same account and address numbers in Electrum. The next unused address may be different from address zero.
>
> Matching addresses help confirm the wallet configuration. They do not establish that Electrum found every payment or that it can sign.
>
> **If any address differs, check the configuration before receiving bitcoin.**

An optional improvement would be **Check an address from Electrum** beneath each row. Let the user paste the destination’s address for a local comparison and report **Matches receiving address 0** or **Does not match receiving address 0. Check the account, address number and wallet configuration.** If Gallium recognizes a different index, identify it. That would help someone comparing an established wallet’s next unused address with its first address.

Keep visual comparison and independent device verification available. Two applications on the same compromised computer cannot independently establish that an address is trustworthy. I would avoid granting a permanent verification badge after a sample match.

## Multisig Overview: what do I know today? (image 7)

The summary now gives the network, wallet type, script type, spending rule, vault number, file and encryption state. **Set password…** is directly accessible. The explanation makes clear that the illustrated wallet file exposes the vault and contains no signing keys. That resolves the ambiguity I saw in the earlier screenshot for this configuration. I would shorten it to:

> Anyone with this file can inspect your vault. It contains no private signing keys. Two signing keys are required to spend.

The checklist is particularly effective in the state shown. The setup matched. The separate key file passed a signing test. Both hardware devices remain untested. The amber and green labels, dates and short descriptions let me see all four facts together. The owner can tell that fewer keys have been tested than are needed for a payment. The page makes no overall claim that the vault is verified.

I would keep **each by itself** in the summary. If there is room, tailor the next sentence to the result:

- **1 of 3 signing keys tested individually.** Two signatures are required to spend. Test another key to check a second signing method.
- **2 of 3 signing keys tested individually.** Two signatures are required to spend. The third key remains untested.
- **All 3 signing keys tested individually.** Two signatures are required to spend.

Individual passes still leave a joint spend untested. Keep the reminder that devices can fail, files can disappear and these checks do not test key backups.

In my fourth impressions I suggested putting an action on every card. Having seen the full checklist and the separate device picker in Signing test, I would keep the two buttons underneath. The current arrangement is easy to scan.

## Details: who holds the keys? (images 6 and 12)

The aligned fields and separate **Connection**, **Protection** and **Rules of this wallet** sections work well. The Passport page explains where the key stays and what Signer does. The vault identifies both hardware devices and the separate key file. File encryption and transport encryption each have a clear context.

For larger vaults I would stack the key locations and fingerprints in separate rows. The semicolon-separated list is readable with three signers; five or seven would be harder to follow.

The phrase “This app never sees the keys” is ambiguous beside the label **Gallium Signer**. I would name both processes explicitly, with wording checked against the actual signing route:

> Gallium Signer opens and saves the wallet file. It opens the separate key file when signing and communicates with the hardware wallets. The main Gallium application never receives private signing keys.

The Passport screenshot repeats the transport in Status and Transport. A minor cleanup would give connection state, transport, protocol, subscriptions and checked header height separate rows.

## What I would change first

1. Explain the watch-only outcome before the Electrum steps, make the signing-test amount and fee easy to check, and tell the user what to do if addresses differ.
2. Reuse the signing-key cards on Passport Accounts and Backup and for Electrum cosigners. Group applications separately from hardware registration. Explain how much redundancy remains after losing a key.
3. Consider optional local address comparison and temporary copy indicators. Polish the Details rows and shorter labels as time permits.

The design principle I would carry forward is simple: let the same key look familiar wherever it appears. During creation I need to know how Gallium obtained it. On Overview I want its test result. On Backup I need its recovery method. On Accounts I need the derivation path. During export I need the destination’s representation of that key. The icon, name and fingerprint can guide me through every one of those tasks.

I would consider the structure finished. A Passport owner can stay focused on a single device, while a multisig owner can inspect mixed key origins, recovery arrangements and the complete spending policy. The strongest improvement is that Gallium now helps the owner check the result of leaving Gallium. My next source of confidence would be a real recovery and a successful import and spend with the intended devices.

**Outside this assessment:** installation and trust in the download, updates, actual wallet creation or restoration, first receipt and device verification, everyday sending and fees, stuck payments, device or password loss, adding a second owner, recovery from backups alone and migration of a funded wallet. The screenshots show guidance for several of these situations; I did not perform them.
