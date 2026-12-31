# Would I use Gallium every day?

**Astra’s impressions from reviewing parts of v1.1.2 → v1.2.0 and the subsequent fixes through `afd0009`.** This is a personal assessment and a set of suggestions for discussion. It records no new findings or agreed work.

**Yes, for a modest spending balance, after I had successfully restored the wallet and spent from it. I would still hesitate to use it for substantial savings.** That judgment sets aside Gallium’s age, adoption, reputation and lack of third-party verification. It rests on the source I read and the tests I ran.

I also draw a distinction between what I would use myself as an experienced Bitcoin user and what I would recommend to a beginner without assistance. I can recognize a missing account, check a derivation path or investigate an uncertain broadcast. A beginner needs the wallet to explain what happened and how to proceed safely.

## What gives me confidence

The separate signer process is one of Gallium’s strongest design decisions. Keeping signing responsibilities apart from the network-facing application gives the user a second place to check a payment. The practical value of that separation depends on the operating system and on how clearly the signer explains what it knows.

I was also encouraged by the attention given to checking previous outputs, signatures and change, and to remembering payments whose broadcast outcome is uncertain. These are hard problems with direct consequences for users.

Separate key files, hardware wallets and multisig give experienced users flexibility in where they keep keys. Descriptors, PSBTs and interoperable exports matter for a different reason: someone may need to recover a wallet years after the original installation has disappeared. I also value the choice of Electrum server, the common hardware driver interface and the distinction between simulated and physically tested devices.

The automated tests I read exercise real transaction construction, signing, restoration and failure handling. The next question is how reliably those components work together over the life of a wallet.

## Where I would start in the interface

The author suggested an **Expert** checkbox. I would try it first in the wallet wizard. A useful first experiment would be to watch someone create a standard wallet, back it up, restore it, receive a small payment and send some of it back. Record where they hesitate, what they think is selected and whether they can explain what they need to keep.

I would label the checkbox **Show advanced options**, leave it off initially and place it next to the choices it reveals. That wording tells people what happens when they tick it. A person restoring an unusual wallet may need one advanced setting without considering themselves an expert.

| Area | Keep visible by default | Candidates for advanced options |
|---|---|---|
| Create | A standard Native SegWit wallet, connect a hardware wallet, restore an existing wallet, and a short explanation of where the keys will live | Custom derivation paths, manual account numbers and script choices for a new wallet |
| Restore | A clear route to every supported backup type, including multisig and older wallets; the network, discovered accounts and what was actually searched | Manual path and discovery overrides, with an explanation of when they are needed |
| Send | Recipient, amount, fee, total, signing device, payment status and a clear indication when sending the entire balance | Custom change settings and less common transaction construction choices |
| Existing wallets | Everything needed to receive, sign, recover and understand the current wallet, including cosigner and file-transfer actions when relevant | Configuration unrelated to the current wallet or task |

Three rules would determine whether I kept the checkbox:

1. **Hiding controls must never silently change a wallet or payment.** If an advanced setting still affects the result, keep its value visible in the summary and give the user a way to edit or reset it.
2. **Warnings and confirmations stay visible.** The selected network, where keys came from, device limitations, backup requirements and signer checks matter at every experience level. The checkbox should never grant permissions or accept device quirks.
3. **Recovery remains discoverable.** Someone holding a descriptor, a key file or an older backup should be able to start from Restore and follow the relevant path. Once a multisig wallet is open, its signing tools belong in the ordinary workflow.

Before extending this across the application, I would test the wizard with advanced options both on and off, including changing the setting halfway through a task. Check the visible summary, the actual wallet or transaction produced, keyboard navigation and what a screen reader announces. The most important question is whether users can accurately describe what they are about to create or sign.

## What would change my recommendation

### 1. Demonstrate recovery from the backup alone

This is my highest priority for confidence in the wallet. For each supported wallet type, I would run the same exercise with test funds: create the wallet, receive funds, set the original installation aside, restore on a clean computer from the intended backup material and spend successfully. Where the format permits, repeat the restoration in independent wallet software.

Cover standard seeds, passphrases, multiple account numbers and address types, hardware wallets, multisig with different signer combinations, separate key files, custom paths and older Electrum wallets. Check that the recovered wallet finds the expected history, balance and change. Record exactly which backup items were necessary.

The earlier account-discovery defect illustrates the stakes: every key can survive while the person restoring the wallet sees an empty account list. The interface should distinguish an unsuccessful or incomplete search from a completed search that found no activity.

### 2. Exercise abnormal payments against a controlled Bitcoin network

I would use Bitcoin Core regtest with the relevant server infrastructure to follow payments through unconfirmed receipts and spends, fee replacement, child-pays-for-parent transactions, reorganizations, mempool disappearance, server changes and broadcast timeouts. Restart Gallium during these scenarios and check what it tells the user, which coins remain available and whether the transaction history converges with the chain.

Repeat representative cases with multiple accounts, multisig and hardware signing. I was encouraged by the code for uncertain broadcasts. I would want to see how it behaves across a restart when the first server accepted the payment but the response never arrived.

### 3. Verify the full hardware-wallet lifecycle

For each supported device and transport, record the model, firmware, platform and wallet type. Import the expected accounts, compare a receive address on the device where possible, receive and spend, then spend the change. Restore the wallet and repeat. For multisig, demonstrate the intended threshold and a replacement signer. Include unplugging the device, cancelling a prompt and retrying.

I would rely on a newly introduced device integration only after the relevant physical-device workflow had been demonstrated. A successful simulator run is useful evidence about the implementation; the physical reader, camera, firmware and confirmation screens still need their own exercise.

### 4. Verify operating-system protections across releases

I would want repeatable evidence on macOS, Linux and Windows for process isolation, file and network restrictions, sensitive input, accessibility, startup and shutdown. Record the OS version and the behavior users see when a protection is unavailable. Repeat after relevant operating-system changes. I have not completed an independent security assessment of these protections.

### 5. Test complete user journeys, especially retries

Two examples from the follow-up review explain why I would invest here. The ordinary Coldcard account import cleared an earlier selection after a failed reread, while the multisig workflow could retain its previous key. The wizard correctly rejected a device for a deep key path, while its explanation was hidden. The five affected crates had passed 234 tests at that point.

For each important workflow, exercise success, cancellation, retry, switching wallets or devices, removing and reinserting media, losing connectivity and restarting. Check the actual controls and messages, then compare them with the wallet or payment that reaches the signer. A test of an internal status string cannot establish that the user saw it.

### 6. Have another reviewer verify the outcome

Give the reviewer the original trigger and the fixing commit. Ask them to repeat the trigger, check a neighboring workflow and identify what remains untested. For UI changes, include the screen the user sees. For a recovery change, include a restored wallet that can spend. Keep the evidence specific enough for someone else to repeat the exercise.

For a release or two, I would give this work priority over expanding the feature set. The wallet wizard is a practical place to begin because a simpler interface and stronger recovery tests can be developed together.

## Where I would use Gallium today

| Use case | My recommendation at the reviewed revision |
|---|---|
| Learning Bitcoin or monitoring a watch-only wallet | Yes |
| A modest everyday spending balance | Yes, after personally completing a recovery and spend |
| A physically verified hardware-wallet integration | Yes, within the specific workflow demonstrated |
| A newly introduced integration without a physical-device run | Experimental use only |
| Substantial personal savings or long-term family multisig | I would wait for stronger recovery and interoperability evidence |
| A complete beginner without assistance | I would first want to see beginners complete the full workflow independently |
| Treasury or institutional custody | I would not recommend it on the evidence I have |

## Limits of this assessment

This reflects a partial source review. The [original report](astra.md) and [fix review](astra-2.md) give the scope, commands and results. I ran the affected Rust tests locally on macOS, including the GUI with Cupertino and Fluent styles. I did not perform the recovery exercises proposed here, use physical hardware wallets, run firmware emulators, test Linux or Windows desktop sessions, or complete a security audit. These suggestions identify evidence I would want before broadening my recommendation. They do not establish that every proposed test is absent from the project.
