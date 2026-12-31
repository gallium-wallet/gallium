# Send, coin selection and transaction review — Astra’s third impressions

**31 December 2026 · Design proposal for discussion.** I looked at the author’s nine screenshots of Send, Review, Gallium Signer and the Passport handoff. I read the selection controls in `crates/gui/ui/{send,coins,addresses}.slint`, `refresh_send`, `spendable_text` and the address spending route in `crates/gui/src/app.rs`, and the input selection in `Wallet::build` in `crates/core/src/builder.rs`. I tried the [interactive demo](send-proposal.html) in Chromium ([coin picker preview](send-proposal.png)). I did not run Gallium, sign a transaction, scan a QR or test a device for this review.

## The moment I want coin control

I enter a payment and leave selection on Automatic. In Review I recognize the source of the money: that was a salary payment. I would prefer to use my exchange withdrawal. The diagram has just shown me something useful. This is where I want **Edit selection…**, directly above the inputs. I should be able to change my mind while looking at the proposed transaction, keep the rest of the payment and review the new result.

I would start with that interaction and make the same picker available from **Send → Coins → Choose coins…**. Today the automatic row reads like an explanation. Someone starting in Send has little reason to suspect that manual selection exists. Keep **Coins → Spend selected…** and **Addresses → Spend from…** for anyone who starts with a particular coin or address. All routes should end at the same editable payment.

### Try it in the demo

1. Open the HTML file locally. The example uses the amounts in the screenshots. Move 0.1 BTC to your own address from a 0.27925970 BTC coin. The wallet loses 858 sat and 0.17925112 BTC returns as change.
2. Open **Choose coins…**. The proposed input is already checked. Turn on **Group by address**. The salary address has two coins and a partial check. Select both. The fee rises to 1,198 sat. Apply the selection and review the two inputs.
3. In Review try **Edit selection…**, clear the checks and cancel. The original draft should still be there. Reopen the selector, choose just the exchange withdrawal and apply. Inspect the new graph. Click a small QR to enlarge it.
4. Go back and try **Max** with that one coin. Switch to **Use automatic selection** and compare the amount. Try **To someone else** to see how the effect on the wallet balance changes.
5. Open the picker, show other compartments and add an invoice. Check the source totals and change destination before authorizing the mix. Try removing the invoice instead. Turn off **Hide unavailable** to see the reasons for disabled rows.

The prototype uses fictional `demo:` strings, local sample coins, fixed fee presets and a simplified native SegWit estimate. It demonstrates the decisions and arithmetic. Its navigation labels provide context; only Send is interactive. The canned QR images encode demo text. The walkthrough stops at the Signer handoff. It lacks real address validation, PSBT operations, device communication and broadcasting. The application’s builder remains authoritative for eligibility, actual fees, dust, change and warnings.

## One payment, one selection

Keep Send on one page. Put **Payment**, **Spend from** and **Network fee** in that order. On desktop I like a live preview beside the fields. On narrower windows it can sit below them. It should show the proposed inputs even when Gallium chose them automatically. This lets me recognize a coin by label before opening Review. With many inputs show a few and **Show all 24**. Use the wallet’s chosen units and digit grouping throughout.

The default source card could read **Automatic · Gallium selects coins from Default only** with **Choose coins…**. After a manual choice show **3 coins selected · 0.35418206 BTC**, **Edit coins…** and **Use automatic selection**. Keep the compartment’s available balance separate from the selected total. An expanded list could allow individual removal. Removing the last coin needs an explicit next choice: select more or return to automatic. Quietly reverting to automatic would be especially surprising with Max checked.

`Wallet::build` orders automatic candidates by confirmation status and then descending amount. In manual mode it takes every chosen coin. Address spending in `app.rs` first gathers non-frozen outpoints for the selected addresses. The distinction I would teach is simple:

> **All selected coins will be spent.** After the payment and fee, any change returns to Default.

If I select three large coins for a small payment, I may be consolidating them deliberately. Show the resulting fee and change. If I select too little, offer **Choose more coins…**, a smaller amount or an explicit return to automatic. Never add another input silently. Let me pick coins before I know the recipient. An incomplete draft can retain the selection while Review waits for a valid payment.

**Max** should describe its scope: “All available coins in Default, less the fee” or “All 3 selected coins, less the fee”. Show the resulting payment amount. In a batch, first account for the fixed payments and the fee, then show exactly what the remainder recipient receives. Recalculate whenever the selection changes. Give particular prominence to any change that would expand Max from one coin to the whole compartment.

## A picker for spending

Reuse the familiar Coins table conventions. Leave freezing, moving coins between compartments and other persistent wallet changes on their management pages. In the picker I would provide:

- Checkboxes with keyboard navigation and Space to toggle. Preserve focus, scroll position and the selection when sorting or filtering. Use a stable outpoint to identify each coin. Two outputs can have the same address and amount.
- Label first, then address and a way to inspect the full transaction ID and output index. Show confirmations, compartment name and swatch, and a sortable, right-aligned amount. Search by label, address, outpoint or amount.
- **Group by address** with a partial checkbox and expandable individual coins. State how many eligible coins the group action affects. If filtering hides part of a group, make its scope explicit. **Select visible** should say how many items it will select. Keep hidden selections in the total and offer a way to reveal them.
- **Hide unavailable** with readable reasons when shown. Use the same eligibility decisions as the builder, including frozen coins, immature rewards, watched outputs and the policy for unconfirmed incoming payments. If a coin becomes unavailable while I’m editing, identify the affected row and ask me to revise the draft.
- A running count, input total, payment, estimated fee and change. **Use 3 coins** applies the draft; **Cancel** discards edits. **Use automatic selection** is a separate deliberate action. Opening or cancelling the picker should leave automatic mode intact.

A later possibility is **Exclude from this payment** for someone who wants automatic selection with one exception. That would be temporary. Freezing already serves a different, lasting purpose. I would first get exact manual selection right.

## Compartments and change

Start within the selected compartment. Put **Show other compartments** one deliberate action away. Showing them gives permission to inspect them only. If the selection crosses the boundary, show each compartment’s contribution, the destination of change and a plain warning about the permanent public record. Preserve the checkbox and typed `MIX` confirmation for this transaction. Reconsider that consent if the selected sources or change destination change. Carry the warning into Review.

If I switch From with an existing manual selection, tell me what will be cleared and what stays:

> **Switch to Personal?** This clears the 3 coins selected from Business. Your recipient, amount and fee settings will be kept.  
> **Cancel** · **Switch to Personal**

For Max, also show the new scope and resulting amount. If change is absent or the builder must use a different arrangement, show the actual result and any address-reuse warning. Avoid promising fresh change addresses before that is known.

## Payment entry and fee controls

For one recipient, give the address or payment request one line. Keep the useful ownership and script information beside it. Use **Label** consistently on Send and Review, with “Optional · Only in your history”. Keep local metadata separate from payment instructions.

Move the `address, amount` and `!` explanation into **Pay multiple…**. Keep fast multiline paste, including recognizing a pasted list in the ordinary field. I would also offer editable recipient rows, **Add recipient**, line-specific errors, a visible remainder recipient and a total. Returning to single entry should preserve a batch in progress or ask before discarding it.

The existing linear 1–300 sat/vB slider gives little travel around 5. I would lead with **Slow**, **Normal**, **Fast** and **Custom**. Show rates, the selected estimate in satoshis and, where practical, the cost of each preset. Offer direct numerical entry; if a slider stays, give lower rates more travel. Identify stale or unavailable estimates. Avoid guaranteeing a confirmation time.

Recalculate from the same builder used for Review as recipients, amounts, inputs, fee rate and change settings change. The preview should have no lasting effect on address allocation or wallet state. Discard stale estimates. If the builder uses fewer change outputs than requested, explain the difference. Keep a collapsed **Advanced options · Replaceable · 2 change outputs** summary. Inside, explain fee increases, the extra cost of splitting and any consequential active setting. A disabled RBF setting should remain visible in the summary.

## Review and handoff

Keep the flow diagram. It shows the source, intended payment, change and fee in one view. For this example, “Sending out 0” takes a moment to reconcile with entering 0.1 BTC. The Signer’s “Move … to yourself” already gives the better explanation. I would use:

> **Review transfer to yourself**  
> Moving to your own address: **0.10000000 BTC**  
> Change to Default: **0.17925112 BTC**  
> Your wallet balance will decrease by **858 sat**, the network fee.

For an external payment show the amount to recipients, fee and total leaving the wallet. For a mixed batch separate payments to others, deliberate transfers to yourself and change. Keep the rate, transaction size, replaceability and local label visible. For consolidations or large batches, offer collapsible groups and sortable input/output tables alongside the graph. Keep every outpoint and destination inspectable.

**Edit selection…** starts with the exact proposed inputs. Apply should rebuild and return to a fresh review. Preserve the recipient, label and fee choices. Do not carry approval or signatures to a changed transaction. Keep edits before signing; a signed or partially signed transaction deserves a distinct workflow. If rebuilding fails, explain why and let me correct the selection.

Secondary copy, file and raw transaction actions could live under **PSBT & transaction tools**. Keep PSBT export prominent when coordinating external signatures or using a watch-only wallet. Tailor the primary action to the next device step. For Passport:

> **Continue to signer…**  
> Review the transaction on Gallium Signer, then scan the animated QR with your Passport.

Keep the orange Signer’s distinct identity, numbered pages, wallet name, grouped addresses, individual change paths, fee and replaceability summary. The author clarified that the small Review codes already open large scannable codes. Keep those thumbnails and their enlargement behavior. The author also reports the standard animated QR works well on Foundation Passport. Keep its timing and size behavior. The entire animation must always fit inside the Signer window, including at supported display scales. I withdraw the suggestions for speed controls and an enlarged Signer mode.

## What I would do first

Start with the shared selector and the two entrances from Send and Review. Then connect the live estimates and balance impact. Those changes would let me discover an unwanted input, replace it and understand the cost without re-entering anything. The other layout, batch and specialist-tool refinements can follow independently.

I would try the integrated design with a single selected coin plus Max, several coins sharing an address, a hidden selection, a newly unavailable input, a compartment switch, a cancelled edit, a mixed batch and a large consolidation. Check keyboard focus and screen-reader announcements as the totals change. This review does not assess installation, creation or recovery, ordinary receiving, confirmations, stuck payments, upgrades or long-term migration.
