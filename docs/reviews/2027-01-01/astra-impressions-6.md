# Export to other wallets: the finishing touches — Astra’s sixth impressions

**1 January 2027 · Design feedback for discussion.** I reviewed the author’s screenshot of the expanded **Want to pay from the other wallet too?** section for a 2-of-3 vault with two hardware devices and a separate key file. The author explained the decision to omit extended private key (xprv) export because of clipboard exposure. I did not inspect the implementation, run Gallium, connect devices or test a migration for this assessment. I’ve omitted wallet identifiers and key material. The wording and layout suggestions below are proposals.

In [my fifth impressions](../2026-12-31/astra-impressions-5.md), I wanted the export page to explain what remains to be done after importing a public wallet. **Want to pay from the other wallet too?** asks exactly the question I would have at that point. I prefer this disclosure to the permanently visible section I originally suggested. Someone setting up a watch-only wallet can finish the public import and address comparison. Someone moving their ability to spend can open the guidance without leaving the destination page.

## Put the separation warning before the instructions

The most valuable sentence in the screenshot warns against entering the recovery words of two keys on one computer. A person could reproduce every address, retain the same 2-of-3 spending rule and still lose the protection they expected against a single compromised computer. Nothing about a successful address comparison would alert them to that change.

I would move the warning above the signing-key cards. Someone following the instructions one card at a time should see it before handling any recovery material. For the illustrated vault:

> **Keep your signing keys separate.** Never enter the recovery words of two signing keys on the same computer. Anyone who controls that computer and obtains both keys could spend from this vault.
>
> Keep hardware wallet recovery words offline. Connect the device itself if the other wallet supports it.

Adapt the threshold warning to the actual spending rule. Keeping individual signers independent also matters when fewer than the required number would be exposed together.

## Explain what the other wallet needs

The opening phrase “give those keys themselves in place of their public keys” made me hesitate. I could read it as an instruction to transfer private keys into the destination application, even for a hardware signer. The opening “You can” also sounds more certain than the hardware compatibility qualifications on the cards.

I would introduce the section this way:

> **This vault requires two signatures.** The vault setup includes all three public keys. To pay from the other wallet, you’ll need a way to sign with at least two of them. The third can remain public-only.

Keep the actual setup sequence specific to the destination. An application may ask the owner to choose a signing device while adding each cosigner. The public export instructions should explain what the owner can do after following those steps alone.

## Keep the individual signing-key cards

The numbered cards are easy to follow. The icons, names and fingerprints let me recognize the same keys I saw during creation, signing tests, backup and account inspection. Here each card answers a different question: how can I use this signer in the other application? The numbers also connect the devices to their derivation paths below.

**Hardware devices.** Keep the qualification about whether the destination supports the device and the option to continue paying from Gallium. The shared reminder to keep device recovery words offline is especially important immediately before the software recovery instructions. An unsupported device should never leave the owner thinking the next step is to type its recovery words into a desktop wallet.

**Separate key file.** The screenshot lists BIP39 words, Shamir (SLIP39) shares and Electrum words. I would make clear that these are possible origins of the key. A destination may support only some of them. I would also name Gallium’s file format explicitly so the reader knows which file the instructions concern.

> **Gallium key files use Gallium’s own format.** To restore this signing key elsewhere, you need its original recovery material and the passphrase, if used. Check that the other wallet supports that recovery format. Keep the original key file until you have verified recovery.

If Gallium already knows the original format, show it on the card. If identifying it would require unlocking the key file, I would keep the conditional explanation. Reading export guidance alone is a poor reason to ask someone to unlock a signing key.

Where a wallet contains signing material that cannot be reconstructed from seed words, such as an independently imported private key, explain what the owner must preserve and any limits on moving it elsewhere. This is a case I would check separately; the screenshot does not show it.

## Make the derivation paths easy to compare

**If the other wallet asks for a type and path** is an approachable introduction to a technical detail. Keep **Copy types and paths**. The illustrated signers use different derivation conventions, so matching each path to the right device matters. I would replace the single line of numbered paths with one row per signer, repeating the device names:

```text
Native SegWit (P2WSH)

Key 1 · Trezor      [derivation path]
Key 2 · Tangem      [derivation path]
Key 3 · Key file    [derivation path]

[Copy types and paths]
```

This would also be easier to scan in a larger vault. Finish with two distinct checks:

> Compare the addresses above before receiving bitcoin. Keep your original wallet and backups until you’ve confirmed that you can sign with the required keys.

Matching a few receiving and change addresses gives evidence about the public setup. I would still want to establish that the intended combination of signers can complete a payment before relying on the new arrangement.

## Keep extended private keys off the clipboard

I agree with the author’s decision to omit xprv export. Clipboard history, synchronization, remote desktop integration and accidental pastes can put a secret beyond the owner’s control. Clearing the clipboard after a timeout cannot recall copies already made. Extended public and private keys can also look similar enough that adjacent Copy actions would invite an expensive mistake.

I would keep the following boundaries clear throughout the export page:

| Information | Handling I would preserve |
|---|---|
| Public descriptors and extended public keys | Copy with a financial privacy explanation. |
| Account types and derivation paths | Keep the dedicated copy action. |
| Public multisig setup | Keep direct file export on removable media. |
| Recovery words | Use the controlled Signer presentation where available. |
| Extended private keys | Keep them out of clipboard actions and **Copy all**. |
| Hardware signing keys | Keep them on the device. |

The public export can remain useful without giving the main application another reason to handle private signing material. The important portability question is whether the owner understands what they need to preserve, especially when a destination cannot open their original key file.

## What I would finish

I would keep the disclosure, familiar cards and copy action. My first changes would be to move the warning above the cards, replace the ambiguous opening instruction and qualify recovery-format compatibility. Then I would line up the derivation paths by device and end with the reminder to verify signing before retiring the original wallet.

The strongest part of this design is that it helps the owner preserve the reasons they chose multisig in the first place. The destination can show exactly the right balance while the owner has accidentally concentrated signing power on one computer. Gallium now gives that risk a visible place in the migration instructions.

**Outside this assessment:** obtaining and updating Gallium, creating or restoring a wallet, backing up or recovering real keys, first receipt and device verification, everyday sending and fees, failed payments, device or password loss, adding another signer, and completing an actual migration or spend in another application.
