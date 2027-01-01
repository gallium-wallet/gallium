# History and the transaction window — Astra’s ninth impressions

**1 January 2027 · Design feedback for discussion.** I reviewed three screenshots supplied by the author: the redesigned History page with its context menu, a confirmed outgoing payment and a confirmed incoming payment. The author explained that opening a row brings up the regular transaction window. I did not run Gallium, read the revised implementation or independently check the accounting. I’ve omitted addresses, QR contents, wallet identifiers, transaction IDs, dates of payments and financial values from the screenshots. The layouts below use placeholders.

**Keep the full transaction window.** I withdraw the suggestion in [my eighth impressions](astra-impressions-8.md) to add a separate small inspector. The ledger now gives me enough information to recognize a payment. When I open it, the graph answers the questions that take real work to resolve from a list of numbers. A second inspector would give me another place to look for the same information.

The remaining opportunity is the top of that window. The first thing I see is a long transaction identifier and two copy actions. To find out what I paid, I read down to the graph. To find out what arrived, I pick a signed amount out of a column of technical properties. I would give the financial result the same prominence it now has in History and Send.

## History: the balance and chart now belong together

The large balance gives my eye a clear starting point. **Available to spend** directly below it answers the next question. The screenshot shows a simple case where the amounts agree. Leaving out empty categories and keeping the transaction count beside the ledger works well. I would keep the restrained white panels and the grouped digits.

The chart has a title, unit, range controls, a step line, a subtle fill and a marker at the latest value. The endpoint now looks consistent with the balance beside it. That resolves my visual concern for this screenshot. I would still check the endpoint, hover marker and axis against a known balance at several window sizes and in both display units. The brief vertical dip is worth preserving when several changes fall into a narrow time interval. I would like the hover text to make a grouped interval understandable.

The next dashboard examples I would inspect are a wallet with frozen or watched funds and one with incoming and outgoing payments pending at the same time. I would want to see why available funds differ from the total and be able to open the pending rows even if their net effect is zero. Check that the available figure agrees with Send under the applicable spending rules, including compartment restrictions.

The compartment selector, free-text search and **All / Received / Sent / Transfers / Pending** controls cover most of my everyday searches. If the panels above remain wallet-wide when I choose one compartment, show **All compartments** in the dashboard while that filter is active. A count such as **12 of 84 transactions** would also clarify the scope. Date and amount filters and a compact density preference can wait until larger histories show a need for them.

## The ledger: keep the second line

The new rows put the purpose of the transaction first. I can recognize a receipt, a payment and a transfer by their icons even before reading the amount. The secondary line preserves useful evidence without asking me to recognize a string of characters from memory. Keep the direction icon when a user adds a label.

Two rows illustrate why the redesign works:

- **Transfer to yourself** shows how much moved and what it cost. The signed column shows only the fee in this example. That is precisely the distinction I want when reconciling my balance.
- **Payment to 2 recipients** tells me the first address is only part of the payment. The count makes it worth opening the graph to inspect the rest.

The combined checkmark and confirmation count saves a column while preserving precision. Provide the full meaning on hover and to assistive technology. Recent confirmations, pending payments and exceptional states need readable names. Keep exact signed amounts, right alignment, the selected unit in the headings, UTC on the date column and the running balance.

### Use “Net amount” consistently

History’s **Change (BTC)** column describes the movement in wallet balance. In the graph, **Change** is money returned to the wallet through a transaction output. These can differ dramatically in the very same payment. I would use **Net amount (BTC)** or **Net amount (sat)** in History, matching the existing transaction window. Reserve **Change** in the graph for returned funds.

### Keep the context menu short

**Details…** and **Copy transaction ID** are good defaults for a confirmed payment. I would consider **Edit label…** for someone organizing many earlier transactions. For pending payments, expose fee increases or cancellation only where Gallium can offer the corresponding operation. Leave raw transaction copying in the full window. On closing the window, I would want to land on the same selected row with the search, filters and scroll position intact.

## Incoming: lead with what arrived

The incoming screenshot makes a particularly strong case for a different summary by transaction direction. The graph already explains the accounting: an external input funds an output to this wallet, and the remainder pays the network fee. The amount credited to this wallet is the full value of the wallet’s output in this example. Reading **Net amount** followed immediately by **Fee**, I could wonder whether I still need to subtract the fee. The graph settles that question, but the header should settle it first.

For a simple receipt like this one, I would use:

```text
↓ Received bitcoin                                  ✓ Confirmed
[date and time UTC] · [wallet]

Amount received                 Confirmations       Received into
+[amount] [unit]                [count]             [compartment]

Label  [local transaction label                         ] [Save]

Transaction flow
[External input] ────────────────┬── To your wallet · [compartment]
                                 └── Network fee

▸ Transaction details                       [Copy transaction ID]
```

If **Received** and **Wallet increased by** would be identical, one prominent amount is enough. The confirmation count and receiving compartment are more useful than a duplicate amount. A saved label could be the heading, with **Received bitcoin** retained as the direction.

Keep the orange fee branch visible. In the technical section call it **Total transaction fee** and keep the rate and virtual size together. For a receipt funded entirely by external inputs, a short explanation such as **The amount shown above was credited to your wallet. You don’t need to subtract the fee** would help a newcomer. Avoid attributing the fee to a particular person unless that is established. A wallet’s view of the inputs alone may not establish the commercial arrangement between the parties.

**External** is a good input label. An input address does not reliably identify the sender or provide a return address. I would avoid **From [person]** or any refund shortcut inferred from that input. Likewise, an external output in a more complex incoming transaction need not be another payment to the owner. Make the outputs belonging to this wallet easy to pick out, and leave other ownership uncertain where appropriate.

For multiple wallet outputs, show the total received and the applicable compartments, with the individual amounts in the graph. If this wallet also contributed inputs, distinguish the gross value of its outputs from its net balance change. A simple receipt template would be misleading for that case. If the fee cannot be calculated, label it unavailable or omit it; zero is a different statement.

## Outgoing: show what I paid and what left the wallet

In the outgoing example the largest output is change. The graph labels it clearly, which makes this much easier to understand than a flat list of outputs. The header should let me reconcile the ledger entry with the amount the recipient got before I inspect the inputs.

```text
↑ Sent bitcoin                                      ✓ Confirmed
[date and time UTC] · [wallet] · [compartment]

To recipient       Change returned     Network fee     Wallet decreased by
[amount]           [amount]             [fee] sat       [amount including fee]
                                        [rate] sat/vB

Label  [local transaction label                         ] [Save]

Transaction flow
[Existing graph with inputs, payment, change and fee]

▸ Transaction details                       [Copy transaction ID]
```

For an ordinary wallet-funded payment, the amount to the recipient plus the wallet’s fee explains the decrease. Returned change remains in the wallet. For a batch, show the recipient count and external total. For a payment that also sends funds to the owner, preserve Send’s distinction between **To others**, **To yourself** and **Change returned**. Where ownership or fee attribution is uncertain, show the known net result and avoid inventing a breakdown.

For a self-transfer, lead with **Transfer to yourself**, show the amount moved and, where known, the source and destination compartments. In an ordinary self-transfer the fee explains the wallet decrease. This is already clear in the new ledger and deserves the same treatment in the full window.

## Both confirmed windows: “Replaceable: yes (RBF)” needs attention

Both screenshots show confirmed transactions and a present-tense **Replaceable: yes (RBF)** field. A recipient could reasonably wonder whether a confirmed payment can still be withdrawn. An owner looking at an old outgoing payment could expect a fee-bump action to be available.

If the field reports explicit sequence signalling, label it **Signalled RBF: Yes** and place it under technical details. Check what the underlying value actually represents first. For pending transactions, show current fee actions separately, based on the wallet’s actual ability to construct a replacement or child transaction. Signalling alone does not establish current eligibility. For a confirmed payment, the confirmation status should be the prominent answer.

## Keep the graph; simplify what surrounds it

I would preserve the grouped addresses, exact amounts, clickable miniature QR codes, proportional connections, central junction, compartment markers and orange fee branch. The junction is especially useful: it avoids implying that a particular input funded a particular recipient. Keep the actual transaction output order, even when change comes first.

The external payment and change cards in the outgoing example have similar visual weight. I would try a small direction icon and a stronger heading for **Sent to**, **Change → [compartment]**, **To yourself** and **To your wallet**. Keep colour available for compartments. Where a destination has a known address label, put it beside the address while retaining the full address. A transaction label describes the payment as a whole; applying it to every output could misidentify a recipient.

Move the full transaction ID, block height, exact timestamp, virtual size, fee rate, RBF signalling and provenance into **Transaction details**. Keep wallet identity, confirmation state and local label editing easy to find. Keep **Copy transaction ID** accessible while collapsed, and **Copy raw transaction** inside the disclosure. I would call the current **Origin** field **Transaction source** or **How Gallium learned about it** so that “reported by the server” cannot be mistaken for the identity of the payer.

## One transaction presentation from review to history

I would reuse the financial summary and graph from Send review wherever the meanings agree. Someone returning months later should recognize the same payment. Before signing, the summary describes proposed amounts and the owner can edit inputs. In History, the summary describes the recorded transaction, its status and the actions still available. Keep input editing and signing controls out of confirmed history. A shared presentation could help keep amount definitions, labels and output roles consistent.

## The next states I would inspect

The screenshots establish the appearance of confirmed payments only. The cases where I would most need guidance are:

- **Newly broadcast or incoming and unconfirmed:** What has Gallium seen? How much is pending, and can I spend it?
- **Fee increase available:** Can I replace this payment or accelerate it with a child? What extra fee would I pay?
- **Replaced or cancelled:** Which transaction superseded this one? Did the replacement confirm? Can I follow the link without counting the original amount twice?
- **No longer seen by the server:** What does Gallium currently know? Avoid implying that the payment has definitely failed or that the money is safe to send again.
- **Conflicted:** Which transaction conflicts with it, where known, and what is the effect on my balance?

I would keep these explanations near the top of the transaction window whenever action or uncertainty matters. They deserve more prominence than the routine technical metadata.

## Priorities

1. Clarify RBF signalling in both confirmed windows. Lead with what arrived or what was paid, and distinguish the whole transaction fee from this wallet’s balance impact.
2. Keep the full transaction window and graph. Reuse the Send summary, with direction-specific wording and a technical disclosure. Check pending and exceptional states before settling the action area.
3. Use **Net amount** consistently, clarify dashboard scope during filtering and strengthen the graph’s output headings.
4. Consider quick label editing, advanced date and amount filters and a compact ledger if longer histories justify them.

The History page now lets me recognize a transaction before I open it. The graph lets me account for the bitcoin once I do. The missing link is a short financial summary at the top of the window that explains why the amount in History is the amount I see.

**Outside this assessment:** installation and updates, wallet creation, backup and recovery, receiving-address verification, constructing or signing a payment, live synchronization, fee changes, cancellation, conflict resolution, device or password loss, adding signers and migrating a funded wallet. I did not test the chart, filters, graph interactions, label persistence or calculations in the revised build.
