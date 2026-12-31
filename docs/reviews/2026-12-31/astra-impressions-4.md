# Wallet Information — Astra’s fourth impressions

**31 December 2026 · Design feedback for discussion.** I reviewed five screenshots supplied by the author: Overview, Backup, Accounts, Other wallets and Details for TangemTrezor, a Bitcoin mainnet 2-of-2 multisig shown with a Trezor and a Tangem. I suggested the checklist in [my second impressions](astra-impressions-2.md). I did not inspect the current implementation, examine the wallet file, run Gallium, connect either device or try an export or recovery for this assessment. The replacement text and layouts below are proposals. The two apparent contradictions about custody need checking against the actual wallet contents and signing routes.

Wallet Information now answers a question I would have months after creating a vault: **What did I check, when did I check it, and what do I still need to do?** The dated result for the Tangem, the untested Trezor and the separate setup comparison give three useful answers at a glance. The sidebar also gives the recovery instructions a permanent home. I would keep that structure and the visual language shared with the creation wizard.

## Overview: what does possession of the file allow?

The first sentence I would investigate is the Password row: “none: anyone with the file can spend”. Overview identifies two hardware signers. Details says the keys are held in Gallium Signer. Someone reading both pages could reasonably wonder whether Gallium copied private keys from the devices and whether losing the computer means losing the bitcoin.

If both private signing keys stay on their devices and the file contains only the public setup and wallet records, possession of the file alone cannot authorize a payment. The privacy consequences still matter. For that case I would write:

> **Wallet file encryption: Not encrypted** · **Set password…**  
> Anyone with this file can inspect your vault. Both signing keys are required to spend.

Base the explanation on the signing material actually available from the file and any additional requirements. A device name or the word “multisig” alone cannot answer the question.

| Unencrypted file | What I would explain |
|---|---|
| Locally stored seed | Anyone with this file may be able to spend your bitcoin. Identify any additional signing requirements. |
| Hardware wallet | The file reveals wallet information. Spending requires the hardware signing key or its recovered equivalent. |
| Hardware-only multisig | The file reveals the vault configuration and records. State how many signing keys are needed. |
| Watch-only | Anyone with the file can inspect the wallet and its activity. The file holds no private signing keys. |
| Mixed multisig | Say how many signing keys the file supplies, whether they meet the threshold and what else is required. One local key in a 2-of-3 vault has different consequences from two. |

### Put the spending rule first

The Kind row repeats the device names and fingerprints already shown in the cards, yet the threshold is missing from Overview. With seven keys that row would be difficult to scan. I would let the cards identify the signers and use the summary for the policy:

```text
Name                 TangemTrezor
Network              Bitcoin (mainnet)
Wallet type          Multisig · Native SegWit
Spending rule        2 of 2 · Both keys must sign
Vault number         0
Wallet file          tangemtrezor-73084c.gallium
File encryption      Not encrypted                 [Set password…]
```

Show a vault number only where the configuration establishes one. Keep the encryption consequence beside the password action.

### What was checked

Keep the device icons, monospaced fingerprints, individual statuses and dates. I particularly like the reminder that an earlier success cannot establish that a device still works or that a file is still available. Keep the explicit qualification that these checks do not test the backups of the signing keys.

I would add a sentence above the cards: **1 of 2 signing keys tested. Both keys are required to spend.** For a 2-of-3 vault with two passes: **2 of 3 signing keys tested. Two signatures are required to spend. The third key remains untested.** Individual tests do not demonstrate a joint spend. Avoid a single “Wallet verified” badge or a security percentage.

| Card | Result | Possible action |
|---|---|---|
| Trezor `2cf78c67` | Not tested · No signing test yet | Test… |
| Tangem `2e1c7ccf` | Signing tested · Passed on 31 Dec 2026 | Test again… |
| Saved setup | Not checked · No setup compared with this vault yet | Compare… |

Use **Not tested** for signing and **Not checked** for a setup comparison. Preserve a distinct public-key match result where one exists. Direct actions on the cards are a refinement; the two buttons below the cards also work well if they open a shared test dialog.

## Backup: what will I need on a new computer?

Keep **Save setup file**, **Copy descriptor** and **Test backup…** together at the top, with the removable drive selector and **Look again**. The author explained that removable-media access keeps filesystem permissions and file-handling code small. I would preserve that boundary. The explanation of where the file goes and what happens to an existing file is useful.

The recovery instructions are personalized, which makes them worth keeping available long after creation. I would replace the nested bullets with three short sections. The following copy is for the vault shown.

### 1. Recreate your vault

Keep the descriptor or setup file. It records the spending rule, both public keys and the information needed to recreate your vault’s addresses. Signing-key backups alone may be insufficient to reconstruct a multisig wallet. Keep the setup private: it can reveal your balance and transaction history. It cannot authorize a payment by itself.

### 2. Recover both signing keys

Both keys must sign each payment. Permanently losing access to either signing key prevents spending from this vault.

| Signing key | What to preserve |
|---|---|
| Trezor `2cf78c67` | Your Trezor or its recovery backup, including the passphrase if used. |
| Tangem `2e1c7ccf` | Your Tangem card, a working backup card, or recovery words if configured with a seed. |

Where Gallium knows the recovery arrangement, describe it specifically. Keep the conditional wording when it cannot tell whether someone has a seed, backup card or passphrase. A person using a seedless card should never be left searching for recovery words they never received.

### 3. Keep your wallet records

Keep a copy of your `.gallium` wallet file to preserve labels, compartments and frozen coin settings. Keep its password if encrypted. These records include decisions about which funds to keep separate and which coins to leave untouched.

I would remove the instruction to go to Wallet → Information when the reader is already there. I would also reuse the latest setup comparison from Overview beside **Test backup…**. Before a comparison, say **No saved setup has been checked yet**. After a match, show its date, which checks passed and **Signing-key backups were not tested**. Make clear which copy was compared where possible. A newly exported file deserves its own check.

## Accounts: make the policy easy to inspect

The screenshot places a long descriptor in a single-line field. A person investigating recovery would have to scroll through it to discover an important detail: the two devices use different derivation paths. I would show the policy, key origins and address counts first.

```text
Multisig 2 of 2
Native SegWit · P2WSH · Sorted multisig

Signing keys
Trezor       2cf78c67       m/48'/0'/0'/2'
Tangem       2e1c7ccf       m/87'/0'/0'

Addresses derived
30 receiving · 20 change

▸ Output descriptor                         [Copy descriptor]
```

Let the full descriptor wrap when expanded. Copy should preserve the exact serialization, including any checksum, without display-only spaces or line breaks. Keep derived counts distinct from counts of used addresses.

The introductory text says anyone with a public key sees its balance and history. An individual cosigner’s extended public key generally does not supply enough information to derive the entire multisig vault. I would use:

> Public account information cannot authorize payments. Sharing the wallet descriptor may reveal your balance and transaction history. Individual cosigner keys can also reveal information about your wallet.

## Other wallets: start with the destination

This page offers the largest usability opportunity. The screenshot combines Electrum cosigner keys, a descriptor and a hardware setup file in one scrollable text area with **Copy all**. Someone trying to move to a particular wallet has to identify the correct section and select exactly the right text. I would reuse the source picker from the creation wizard and rename the sidebar entry **Export to other wallets**. “Other wallets” could mean other Gallium wallets on this computer.

> **Where do you want to use this wallet?**  
> Use this wallet in another application or register it on a hardware wallet. These exports contain private financial information. Keep them confidential.

The following choices reflect destinations named in the screenshot. Each needs checking against the target version, supported account type, actual paths and import format before making compatibility claims.

| Destination | What the choice would open |
|---|---|
| Sparrow Wallet | Output descriptor and import guidance |
| Electrum | Individual cosigner public keys and the spending rule |
| Bitcoin Core | Descriptor import information for the supported version |
| Specter | Descriptor and relevant import instructions |
| Nunchuk | Descriptor and relevant import instructions |
| Coldcard, Passport or Keystone | Device-specific setup requirements and the removable-media save action |

Keep **All export formats** and **Copy all** under a disclosure for people who want the complete text. A format being available for export is only one part of interoperability. Importing it, deriving the intended addresses and successfully spending with the required signers are separate checks.

### Electrum example

Show **TangemTrezor · Bitcoin mainnet · 2 of 2** and instructions for creating the corresponding multisignature wallet. Give each cosigner a separate card with its name, fingerprint, complete exportable key and **Copy key** action. For the example, identify the Trezor as `2cf78c67` and the Tangem as `2e1c7ccf`. Make it easy to tell which key was just copied. Check how the target handles the two different origins before promising a signing workflow.

### Sparrow example

Show the same wallet identity and policy, then the full output descriptor with **Copy descriptor**. Explain that importing the public configuration recreates the address policy and that signing devices may need separate configuration. Keep the same privacy explanation near the copy action.

### Compare after importing

Offer the first few receiving addresses with their indices, **Copy** and an enlarging **QR** action. Include change addresses under a disclosure. Ask the user to compare the same indices in the destination wallet before relying on it. This is especially useful with mixed derivation paths. Matching a sample of addresses gives evidence about the public configuration; it cannot show that the destination found every transaction or that the devices can sign together.

## Details: where do the private keys live?

The Keys row says “only in Gallium Signer” and describes keys remaining unlocked until the wallet closes. That sounds like locally stored signing material. If both private keys stay on the illustrated devices, distinguish the process that opens the file and coordinates signing from the devices holding the keys. I would also name the object being encrypted, since the Server row is immediately above Encryption.

```text
Connection
Server                  enas.galaxy:50001
Status                  Checking headers from 981793…
Transport               Show the actual connection type

Wallet protection
Wallet file encryption  None
Private signing keys    On Trezor and Tangem
Signing                 Both keys required
Gallium Signer          Coordinates hardware signing

Wallet policy
Gap limit               20 addresses
Auto-freeze below       1 000 sat
```

For a locally stored seed, explain which process holds the private keys while unlocked and whether the main application receives them. For a watch-only wallet, say **No private signing keys · Signing requires an external signer**. For a mixed vault, show custody per key. The same wallet-specific facts should drive the Overview warning, recovery instructions and Details explanation.

## What I would address first

1. Verify the password warning and private-key location against the actual custody arrangement. These two statements shape what an owner believes happens if the wallet file is lost or copied.
2. Put the spending threshold on Overview, qualify the public-key privacy explanation and organize exports by destination.
3. Split recovery guidance into the setup, signing keys and wallet records. Surface key origins in Accounts and the dated comparison on Backup.
4. Consider direct test actions on the verification cards once the wording is settled.

The strongest part of this design is the continuity from creation to later use. A person can return to identify the vault, see what was tested, find recovery instructions and obtain material for another wallet. I would preserve the sidebar and dated checklist. The next interaction I would prototype is choosing an export destination and comparing addresses after import.

This review covers Wallet Information only. I did not assess installation, updates, payment handling, fee selection, confirmation or failure handling, actual device or password loss, adding another cosigner, or migration of a funded wallet to another application.
