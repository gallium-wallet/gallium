# Importing a multisig vault and checking its backup — Astra’s second impressions

**31 December 2026 · Design feedback for discussion.** I reviewed ten screenshots supplied by the author: importing a 2-of-2 vault, assigning and checking a Trezor and a Tangem, reviewing the result, opening the signing test and comparing two saved setups. The author says the intervening Backup page follows the creation flow covered in [my first impressions](astra-impressions.md). I helped propose that design. I did not run this build, read its implementation for this assessment, connect devices or perform a recovery. The quoted replacement text below is proposed copy.

The strongest part of this design is that I can assign a device today, check its public key when I have it with me, test its signing ability and compare the copy of the setup I put away. That flexibility matters when the keys live in different places or belong to different people. My main request is to keep those four results distinct all the way through Review.

## Opening an existing vault

The first screenshot already shows two fingerprints from the imported setup. Yet the window says “New wallet”, the heading says “Add the 2 keys to your vault” and the counter says “0 of 2 added”. Someone trying to recover an existing balance could reasonably wonder whether Gallium read their file or started a fresh wallet.

I would acknowledge the successful import immediately. Keep the familiar layout and change the language for this route:

| Element | Creating a vault | Importing a vault |
|---|---|---|
| Window | New wallet | Import wallet |
| First step | Spending rule | Vault setup |
| Second step | Add keys | Identify keys |
| Heading | Add the 2 keys to your vault | Where are your signing keys? |
| Progress | 0 of 2 added | 0 of 2 assigned |
| Row action | Add key | Where is it? |
| Next step | Review vault | Review vault |

For the example shown:

> **Where are your signing keys?**
>
> Gallium found both public keys in your setup file. Both keys must sign each payment.
>
> Choose where you’ll sign with each key. If someone signs elsewhere, choose “Signs elsewhere”. You can connect your devices now or check them later.

That tells me what Gallium already knows, what I need to supply and whether I need my devices beside me.

## Assigning and checking the devices

The device icons are easier to scan than the earlier initials. Keep the connection badges, the visible **untested** labels and the prominent route for someone signing elsewhere. A short explanation such as “Send the transaction to the cosigner using Copy PSBT” would help explain that option. Use the same label in the instructions and the picker.

The first key’s picker shows Tangem disabled and says why. This is a useful improvement: I can see the option and understand why choosing it would fail. Where the path is the reason, I would say “Tangem can’t sign at this key’s derivation path” and offer the path in expandable details. Keep the explanation readable even when the control is disabled.

The third screenshot shows a full green progress bar and “Keys: 2 on hardware wallets” while both rows say **Not checked**. The individual badges are helpful. The overall summary sounds more certain than the evidence. I would use a blue bar for assignment progress and one line beneath it:

> **2 of 2 keys assigned · Neither device checked**

After the first check: **2 of 2 keys assigned · 1 of 2 devices checked**. For an external cosigner, show **Signs elsewhere** and count only devices that Gallium can check here. Keep the option to continue without connecting them.

The signer’s Trezor result identifies the fingerprint and puts the firmware notice beside the successful read. Keep both visible. In the app, use **Key matched** only if Gallium compared the expected full public key with the one returned by the device. A fingerprint helps someone identify the row; it cannot establish the full match. If the operation only read a key, **Read from device** describes that result accurately.

For a confirmed match I would show:

> **Trezor** · Key 1 · Fingerprint `2cf78c67`  
> ✓ **Key matched** · Matches the imported vault. **Edit**

Keep the device name and monospaced fingerprint together on every screen. If the user changes that assignment, clear the earlier check result. Distinguish a cancelled check from a device returning a different key. Explain the mismatch on the affected row and offer **Try again** and **Change device**.

## Reviewing the imported spending rule

The review makes the network, script type, vault number, devices and fingerprints easy to compare. Carry the check status forward too. From Review alone I cannot tell whether either device was connected. A user who deferred both checks should still see that choice reflected here.

The sentence I would change first is the warning ending “2 of 3 is safer.” Someone restoring a 2-of-2 vault may be bound by an agreement requiring both parties to approve every payment. A third key changes that arrangement. Changing the rule would also produce a different vault with different addresses; it cannot restore the original funds under a new rule.

**During import:**

> **Both signing keys are required.** This is a 2-of-2 vault. Make sure each key can be recovered. The setup file alone cannot authorize payments.

**During creation, when selecting 2 of 2:**

> **Every key is required.** If you permanently lose access to either signing key, you cannot spend from this vault. A 2-of-3 vault would let you spend if one key became unavailable.

This distinguishes losing a device or a paper backup from permanently losing the ability to sign. For the heading, use **Both keys must approve each payment** for 2 of 2 and **All 5 keys must approve each payment** for 5 of 5. Keep “Any 2 of 3” where there is a choice.

## Testing the signing keys

The revised signing dialog fits the wizard. The individual cards, icons, fingerprints, Test buttons and “None tested yet · 2 signatures needed to spend” make the starting state clear. Keep the expected payment details and instruction to decline unexpected amounts visible before the device prompt. The longer explanation belongs under **How the test works**. Keep **Skip** and the route back through **Wallet → Signing test**.

An imported vault may already hold funds. I would replace “before you send coins to it” with wording that works for both creation and recovery:

> **Test your signing keys**  
> Check that your signing keys work with this vault. The test uses a simulated payment. No bitcoin moves.

The import sequence shows the dialog before either test. Even when both individual tests pass, the next question is whether the two signers can complete the same transaction together.

## Comparing the saved setup

This is the most useful addition since the first review. The screen accommodates a setup file on removable media or a pasted descriptor, consistent with the author’s decision to limit filesystem access. “Nothing is changed” is reassuring when someone is about to compare a file that may belong to another wallet. I would shorten the heading to **Does this backup match “TangemTrezor”?**

### When the file belongs to a different vault

The mismatch example is particularly helpful because the two vaults share keys. Gallium identifies both the different rule and the extra fingerprint. Keep that detail, the clear warning and the route to save the correct setup. A compact presentation could read:

> **This backup describes a different vault.**  
> Do not rely on it to restore “TangemTrezor”.
>
> Open vault: **2 of 2**  
> Selected backup: **2 of 3**, with an additional key `703988ca`
>
> **Choose another file** · **Show this vault’s backup**

Give different guidance when the comparison cannot run. A drive access failure calls for checking the media and trying again. An unreadable file calls for another copy. An unsupported format calls for a supported export. If information is missing, say which checks could not be completed. Reserve a definite mismatch for a comparison that actually established a difference. Clear the old result when the selected file or pasted descriptor changes.

### When the setup matches

The green result explicitly says the signing-key backups were not tested. Keep that qualification. I would replace “It finds the vault’s coins again” because comparing the configuration does not demonstrate that a fresh wallet discovered every transaction.

> **This backup matches your vault.**  
> The spending rule, public keys and derivation paths match. This setup can recreate your vault’s addresses.
>
> You still need both signing keys to spend. Their backups have not been tested.

An optional **What was checked** section could list the rule, script type, public keys, paths, first receiving address and first change address. Include only checks actually performed. State whether the network was confirmed where the format allows it. Where a comparison was unavailable, say so.

## What I would want to see later in Wallet Information

Someone returning months later should be able to tell exactly what was demonstrated. I would use a short **Vault checks** list with a date or “this session” beside each result and direct access to **Test backup…** and **Signing test…**. Avoid an overall security percentage or a blanket “Wallet verified” badge.

| Result | What it establishes |
|---|---|
| Setup imported | Gallium read the public configuration. |
| Key assigned | The user told Gallium where they expect to sign. |
| Key matched | The device returned the expected public key, provided a full comparison took place. |
| Signing test passed | That key signed the simulated transaction and its signature was checked. |
| Backup matched | The saved public configuration matched the open vault in the checks listed. |
| Recovery demonstrated | A clean installation reconstructed the vault from the intended backup materials alone. |
| Spending demonstrated | The required combination of signers completed a real spend. |

For the example, the checklist could show each device and fingerprint with separate key-match and signing-test results, followed by the most recent setup comparison. A past success cannot tell the user whether a device is available or a file is readable today. Only claim recovery or spending when there is evidence of that exercise.

## Overall assessment and limits

I would keep the visual structure. The device picker, optional checks, revised signing dialog and specific mismatch explanation make this a much easier workflow to follow. The changes I would make are mainly about recognizing an existing vault, explaining an all-keys-required rule accurately and showing which checks remain outstanding.

The next evidence I would want is a clean restore with the saved setup and independently recovered signing keys, comparison of receive and change addresses, discovery of the expected history and a spend using both signers. The screenshots do not show that exercise. I also did not assess installation or updates, ordinary payments and fees, payment failures, recovery after losing a device or password, adding another person, or migration to other wallet software in this follow-up.
