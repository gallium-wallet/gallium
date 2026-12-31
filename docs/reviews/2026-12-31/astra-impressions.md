# Gallium’s redesigned wallet wizard — Astra’s impressions

**31 December 2026 · Design feedback for discussion.** I reviewed the author’s screenshots of the original multisig form, the redesigned import and hardware screens, all four multisig steps, two signer pages and the signing test before and after testing. I also drew the earlier [interactive proposal](multisig-proposal.html) ([image](multisig-proposal.png)). This is feedback on a design I helped propose, so my agreement with the result is not independent validation.

I did not run the redesigned app, inspect its implementation for this assessment, operate a device or try a recovery. Below, “shown” refers to the screenshots. Suggested wording and behavior are proposals. The author explained the reason for limiting file access and manually enlarged the windows to show the content. The screenshots give me no reason to change the default window size.

## What changed for the person using it

The old multisig form asked me to understand key sources, seed lengths, device controls, an import field, a spending rule and backup advice before I could tell what to do first. The new flow lets me answer one question at a time:

1. **Spending rule:** How many keys must approve a payment?
2. **Add keys:** Where does each key come from?
3. **Review:** Is this the vault I meant to create?
4. **Backup:** What do I need to keep?

Then Gallium offers to test the keys before I deposit money. That last step and the personalized recovery instructions improve on my original proposal. I would keep the structure and concentrate on the points where a user could mistake progress for proof: a key was added, a file was copied, a signature passed, or a wallet was created. Each tells me something different.

## Importing a wallet

“What do you have?” is a good opening question. Grouping the cards by restoring a wallet, importing individual keys or watching, and moving coins off old keys makes the distinction between importing and sweeping much easier to find. Keep the large targets, clear selected state and explanation that a sweep moves the funds without retaining the old keys.

I would give the cards the same outline icons used in **Where is key 1?** A person can recognize a device, eye or key before learning terms like WIF or xpub. Keep those terms in the descriptions where they help someone match a backup to an option. Shorten the hardware card because the next page already lists the manufacturers:

> **Hardware wallet**  
> Connect your device to find its accounts. Your private keys stay on the device.

Keep a direct route to every supported backup type. Someone restoring a vault from a descriptor or setup file should be able to start there without first choosing a new spending rule. For account discovery, distinguish an incomplete search from a completed search that found no activity.

## Choosing and connecting hardware

The sidebar keeps the device, network, current step and remaining work visible. The USB, Bluetooth, NFC and QR labels help me decide what I need at hand. Keep the amber **untested** label and any consequential limitations visible, including whether the device can display an address. Reusing this selection pattern inside multisig makes a second encounter with the same device familiar.

The expanded Trezor specifications push several other devices down the list. I would keep the models and connections on the card and put longer capabilities, pairing details and first-use guidance under **Supported features and requirements**. Consider recognizable monochrome device icons in place of two-letter abbreviations. Keep the device names in text.

The numbered connection instructions, passphrase note and expandable model-specific help work well. Match the instructions to the controls on each route. The ordinary Trezor screen offers USB and Bluetooth, yet starts by telling everyone to plug in a cable. The multisig dialog explains the Safe 7 exception and has a single **Read key** button. For the ordinary screen I would use:

> 1. Turn on and unlock your Trezor. For USB, plug in the cable.
> 2. Close Trezor Suite if it’s open.
> 3. Choose a connection below and follow Gallium Signer.

Use the device card to show **Ready to connect**, **Waiting for confirmation on Gallium Signer…**, then **Accounts read** with the model and fingerprint when known. Keep the passphrase reminder visible: a different passphrase opens a different wallet. Identify where to enter it for that model.

## Creating a multisig vault

### Spending rule

The best part of the first page is the sentence explaining what losing a key means for the selected rule. For 2 of 3, I can immediately see why I need all three public keys at setup and how I could still spend with two signing keys later. Keep the conditions about the other keys and the vault setup. A subtle information panel could draw attention to this explanation. Check the wording for both extremes: any one key can spend, or every key is required.

Keep **Import an existing vault** visible and retain the existing local advanced sections. I would avoid another global Expert switch. A collapsed section should summarize any consequential change, such as **Vault number 3**. If a custom path overrides an account selection, show the effective path and leave its recovery warning visible. Folding a section should preserve the values. Show the passphrase choice when creating or entering a seed, with its scope clear.

### Adding keys

The highlighted next slot, progress bar and completed cards make the next action clear. Keep **Add key** available on any empty slot. The repeated “0 of 3 keys added” below the cards can go when the progress label already says the same thing. Retain an accessible progress announcement.

**Where is key 1?** is the strongest small dialog in the redesign. Each of the six sources has an icon, a name and a short explanation. “Existing wallet — Open a wallet first” explains a disabled choice. Keep word count and passphrase controls with the seed choices. The dimmed vault behind the dialog helps me remember what I’m adding the key to.

For a completed card, I would show **Trezor**, **Key 1 · Hardware wallet**, **Fingerprint `2cf78c67`**, and **✓ Added** with **Edit**. That removes the repeated device name. Keep the fingerprint visible after a signing test too. Use monospaced fingerprints everywhere people compare them.

Keep the meanings of **Added**, **Checked against device**, **Signing test passed**, **Unavailable** and **Needs attention** distinct. An imported public key can be present before its owner has demonstrated signing. For a cancellation, keep the message on the affected row and make the choices explicit:

> **Key 2 · Trezor**  
> The request was declined on Gallium Signer.  
> **Try again** · **Choose another source**

After a failed replacement or reread, make it clear which key, if any, is still selected. Preserve unrelated rows. Check Back, cancellation, retries, removing media, swapping devices and changing the spending rule partway through. Compare the visible result with the keys that actually reach the signer.

### Key reuse and privacy

The two similar amber paragraphs on Add keys and Review compete with the task. Group affected wallets by reused key. Put one notice beside that key and retain a concise summary on Review. For example:

> **This key is also used in two wallets**  
> TangemTrezor and TangemTrezorRestored use this key. Reuse may let observers link transactions from different vaults.  
> **Change vault number…** · **Learn more**

Offer that shortcut where a different vault number changes the relevant key. Explain beforehand if changing it will require devices to be read again. Avoid promising that every observer can always link both vaults. A muted amber background and one outline would make the notice easier to scan.

### Review and the first receiving address

The rule, network, script type, vault number and three fingerprints are easy to find. Keep the list in the same order on the app and signer. Show which keys need an external cosigner, device or file and whether the user has actually checked them. A short sentence about how to obtain the required signatures is more useful than an unconditional claim that two signers are available. Put full paths and other technical details in an expandable section.

The orange signer is visually distinct from the app. Keep that distinction and the independent reminder to preserve the descriptor. The default wallet name produced a wrapped “2 of 3 · Multisig 2 of 3” heading. Give the name and the actual spending rule separate lines, so a user-chosen name never substitutes for the rule:

```text
Multisig 2 of 3
2 signatures required · P2WSH · Mainnet

2cf78c67   Trezor
2e1c7ccf   Tangem
703988ca   Key file
```

The wizard says the signer will show the first address. I saw signer pages 1 and 3; I did not see the address page. Tell users where they can independently compare that address before funding, including when a device lacks a display. Fingerprints help identify the entries; they cannot establish the whole vault configuration on their own.

## Backup and recovery

The prominent save and copy actions, **Not saved yet** badge and key-by-key instructions are the most consequential improvements. They explain what an owner of this particular vault must preserve. Keep the privacy warning: the public setup can reveal balances and history. It cannot authorize a payment by itself.

I would title the page **Name and back up your vault**. Put the destination next to **Save setup file**, and offer **Copy descriptor** as the alternative. Explain that these are two ways to preserve the vault configuration. Keep the recovery checklist available later under Wallet → Information, with an optional printable version that omits secrets and explains the privacy of any public wallet data included.

For the example shown, separate three purposes:

* **Reconstruct the vault:** preserve the descriptor or an equivalent setup file containing the rule and all three public keys. Two signing keys alone do not describe the third participant.
* **Spend:** retain access to any two signing keys. List each fingerprint and its recovery route: Trezor or its backup, Tangem or its applicable backup, key file plus its password or the underlying seed where available. Include any required passphrase. If Gallium cannot know whether a device uses one, say “if used.” Never show secret values. Encourage independent backups for all three keys to retain redundancy.
* **Keep wallet records:** explain the separate role of the wallet file for labels, compartments and frozen coins. Distinguish its password from a key-file password and a seed passphrase. For watch-only restores, describe monitoring and where signing happens.

The “When you click Create” panel mentions BitBox02, Ledger and Passport in a Trezor, Tangem and key-file vault. Limit device guidance to the chosen signers. For this example:

> Gallium Signer will show the three keys and the first receiving address. Check them, then choose a password for the wallet file. After creation, you can test the signing keys before receiving bitcoin.

### Preserve the removable-media restriction

The author explained that direct saves are limited to removable media to keep filesystem permissions and the amount of file-handling code small. I would keep that boundary. It also encourages a copy away from the original computer and can help avoid accidentally saving to a synced folder. Explain the restriction at the point where someone encounters it:

> **No removable storage found**  
> Gallium limits which folders it can access. Insert a USB drive or memory card and choose **Look again**, or copy the descriptor and store it yourself. Keep it private: it can reveal your vault’s activity.

The screenshots show creation proceeding while **Not saved yet** remains visible. They do not establish whether a confirmation appeared in between. If there is no confirmation, offer **Save setup file** and **Continue without saving** with a short explanation of the consequences and where to find the setup later. Leave room for someone who has already stored it independently.

Distinguish **Not saved**, **Copied to clipboard**, **Saved to file** and **Setup checked against this vault**. A clipboard copy is temporary and may enter clipboard history. A successful write says where a file went. A successful comparison says what it contained. If the configuration changes after export, make clear that the earlier copy describes the previous setup.

## Before the first deposit: the signing test

Offering a test immediately after creation is a real improvement over my proposal. The screenshots show the key file reported as tested during creation and both devices later marked successful. This gives an owner a chance to discover a problem while the vault is empty.

Carry the wizard’s cards, icons, fingerprints and progress bar into the signing test. Put each result beside its **Test** or **Test again** button. Keep **Skip** and the route back through Wallet → Signing test visible. Change the closing action to **Done** when finished.

> **Test your signing keys**  
> This uses a simulated payment. No money moves.  
> **3 of 3 keys passed individually · 2 signatures required**

Before each device prompt, show the expected amount, destination and zero fee, including devices that display only the outgoing amount. Keep the instruction to decline unexpected details visible. Move the explanation of how the simulation works under a disclosure. Tailor device examples to the selected hardware.

For a 2-of-3 vault, show progress in terms of what was demonstrated: **None tested**, **One passed; one more needed**, **Two passed; test the third to check your spare**, **All three passed individually**. A failed or skipped test needs its own status. Individual tests do not establish that a pair completed a transaction together or that a backup can restore spending access.

## On a new computer, or years later

I would offer **Wallet → Test backup…** using the same removable-media reader or pasted descriptor, subject to checking whether the existing importer can be reused. Compare the network where encoded, spending rule, script type, all public keys, origins and derivation paths, and a sample of receive and change addresses. Identify any information the format cannot confirm. A successful result could say:

> **This setup describes the same vault.** You still need access to two signing keys to spend.

For stronger evidence, restore on a clean installation from the intended materials alone, check history and change, and spend test funds with the required combination of keys. Repeat in another wallet where supported. Include a missing device and a replacement signer. This is the exercise that would most increase my confidence in long-term recovery.

## Where I would reuse the design

Keep blue for the active choice or next action, green for a completed check, grey for pending or unavailable choices, amber for attention and red for errors or consequential danger. Pair color with text or symbols. The secondary text looked faint in several screenshots; measure contrast in the actual themes. Check keyboard navigation, focus after closing a dialog, screen-reader announcements and both widget styles. Keep warnings and active settings visible when details are folded.

For Send, keep recipient, amount, total, fee and any whole-balance choice easy to see. Group less common payment settings under local disclosures. Carry the same hierarchy into transaction review, device status and Settings. Preserve the signer’s distinct appearance.

I did not assess downloading or verifying Gallium, ordinary receiving and spending, fees, waiting for confirmation, payment failures, updates, actual loss of a device or password, or moving a funded vault to another wallet in this review. These screenshots show a clearer route through setup. The outstanding question is whether someone can follow it unaided, explain what they saved and recover the vault later.
