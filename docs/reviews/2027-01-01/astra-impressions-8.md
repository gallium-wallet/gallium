# History: what happened to my bitcoin? — Astra’s eighth impressions

**1 January 2027 · Design feedback for discussion.** I reviewed the author’s History screenshot and read `crates/gui/ui/history.slint`, `crates/gui/src/chart.rs`, `crates/gui/src/models.rs` and the History and dashboard refresh code in `crates/gui/src/app.rs`. I ran the [interactive proposal](history-proposal.html) in headless Chromium. I did not run Gallium or inspect a live wallet. The [rendered preview](history-proposal.png) and demo use invented transactions. No wallet addresses, identifiers, balances or QR contents from the screenshot are reproduced here.

History is where the old Gallium has been hiding. After the new wallet wizard, Receive and Send, I land on a small accounting spreadsheet with a cardiogram attached. There is a lot of useful information here. The presentation makes me work surprisingly hard to answer ordinary questions: **How much can I spend? Has the payment I expected arrived? Does anything need my attention? Where did my bitcoin go?**

I would keep the desktop ledger, its precise amounts and its running balance. I would change what draws the eye first. Start with the money, make pending activity easy to investigate, then let the owner scan transactions by what happened.

## The first look: how much can I spend?

The balance currently has about the visual prominence of a section heading. The transaction count appears beside it and again above the list. I would give the balance the largest type on the page, retain Gallium’s digit grouping and the current unit, and keep the count with the transactions.

Below the total, show **Available to spend** where Gallium can calculate it consistently with Send. Explain what is frozen, watched or awaiting confirmation when those distinctions matter. A watch-only wallet needs wording that reflects its signing capabilities. The categories can overlap. The amount available should come from the same spending rules used to prepare a payment. A whole-wallet figure should not imply that all compartments can be spent together without a deliberate decision.

When nothing is pending, I would omit “Unconfirmed: none”. When something is pending, I would make it clickable. `refresh_dashboard` sums the signed changes of unconfirmed transactions, excluding replacements and conflicts. Equal incoming and outgoing amounts can leave a net zero alongside two payments the user cares about. Show incoming and outgoing activity separately and let **2 pending transactions** take me straight to those rows.

## Give the chart a name, a unit and a useful timescale

I like the step line. Bitcoin balances change at transactions, and a smooth curve would suggest activity between them. The chart code already supports a hover crosshair and groups long histories into columns that preserve highs and lows. Keep those capabilities. Label it **Wallet balance over time · BTC** or use the selected unit. Give me **1M, 3M, 6M, 1Y, All** so that a decade of history does not obscure last month’s activity.

I would use a white panel, quiet grid lines, a blue step line, a restrained fill and a dot at the latest balance. Start each shorter period at the balance immediately before it. A period with no payments should still show that opening balance. Keep the emphasis on the wallet’s own activity.

### One thing I would check before polishing the chart

In the screenshot the endpoint appears higher on the vertical scale than I would expect from the displayed total. **This is a visual observation. I have not established a calculation or rendering defect.** The dashboard reads the wallet total, while the chart uses historical balances. The Slint path has a fixed viewbox and the grid and hover marker have separate positioning code.

I would compare a known last transaction, its running balance, the dashboard total, the hover value and the endpoint against the grid. Repeat at different window proportions, in BTC and sat, with pending activity and after several transactions fall into one chart column. Check which balances include which funds before drawing conclusions. If the definitions intentionally differ, label them. The demo uses one scale for its grid, line, endpoint and hover marker; that demonstrates the intended presentation only.

## Whose balance am I looking at?

The current compartment selector filters the ledger. `refresh_dashboard` continues to use the whole wallet. Someone looking at a filtered list could easily attribute the balance above it to the selected compartment.

The demo takes the conservative option: **All compartments** stays beside the balance, the chart names the wallet, and the filters live under **Transactions**. Filtered results say how many rows match. Gallium already suppresses running balance values during search or compartment filtering. The proposal hides the entire column while the visible transactions cannot explain the sequence of balances.

I would enjoy a compartment-specific chart if Gallium can establish historical balances accurately. A transaction can involve several compartments, an internal transfer can move value between them, and the owner may have reassigned coins since the payment. Summing whole-wallet changes for every matching transaction would give misleading results. Keep the global view unless the historical accounting supports the alternative.

## The ledger: tell me what happened first

The first two columns currently tell me that an old payment is confirmed, twice. Then I get a timestamp and a compartment. Only after that do I discover what the transaction was. I would lead with the description, retain the timestamp and compartment, combine status and confirmations, then align the signed balance change and running balance on the right.

### Give unlabeled payments a useful name

Gallium already prioritizes labels. Preserve the direction icon when a label exists, too. A label tells me the purpose; the icon tells me which way the bitcoin moved. For unlabeled transactions, use **Received bitcoin**, **Sent bitcoin** or **Transfer to yourself**, with the relevant address or other useful detail underneath. Keep full addresses and transaction IDs accessible for inspection.

When the underlying transaction supports a more specific description, tell me **Payment to 4 recipients**, **Everyday → Savings** or **Consolidation · 12 inputs, 1 output**. Avoid guessing a counterparty or purpose from an ambiguous transaction. Preserve explicit mixed-compartment warnings and the existing relationship between an original payment, its replacement and any cancellation.

### Reuse Send’s accounting language

If I move bitcoin between two accounts of my own, the amount moved and the wallet balance decrease answer different questions. The demo’s **Transfer to savings** row shows the amount moved and the network fee underneath the label. Only the fee appears in the wallet change column. Opening an outgoing payment separates what the recipient got, the fee and the total decrease. This is the same distinction that makes the redesigned Send preview so useful.

Keep exact right-aligned monospaced amounts, explicit signs, grouped digits and a running balance. Put the unit in the column headings. A quiet red or dark outgoing amount is sufficient; save the strongest warning treatment for payments that need investigation. Direction must remain readable without colour.

### Make confirmation status earn its space

For ordinary historical payments, a checkmark and the exact count fit in one column. Explain the count on hover and to assistive technology. For recent activity, show **Pending** or the number of confirmations as it grows. Six is a conventional reference point, never a guarantee of finality.

The current status code also distinguishes replaced, cancelled, conflicted and no longer seen by the server. Those states deserve clear language. A payment the server no longer sees should stand out from an ordinary pending payment. Preserve the explanation of what superseded a transaction and provide a route to its successor where available. Show fee options only when the actual transaction supports them. The existing model already consults fee-bump options; I would make the applicable actions easy to discover from a pending row.

## Finding a payment months later

Retain search by label, address and transaction ID. I would put **All, Received, Sent, Transfers, Pending** beside it, with less frequent filters in a disclosure: status, date range and amount range. Keep active filters visible and offer **Clear filters**. Someone may remember roughly how much they paid and when, even after forgetting the recipient’s label. Say whether amount filtering uses the payment amount or net wallet change. The demo uses the absolute wallet change in satoshis.

UTC is useful for comparing events across systems. The proposal keeps it explicit. A friendlier detailed view could use Today or Yesterday with the complete timestamp available, while Compact could retain the current ISO-style date. This is a preference, well below the balance and transaction presentation in importance.

I would offer **Detailed** and **Compact** as display preferences. Detailed gives a payment a second line for context. Compact preserves the scan speed of the original desktop ledger. Both should keep the same filters, keyboard access and transaction actions. I would avoid turning every payment into a separate large card.

## Inspecting a payment

In the code I read, a click selects a row and a double-click opens the transaction. I have not seen the current transaction details window. Before changing that behaviour I would look at incoming, outgoing and pending examples and see what the existing window already does well.

The proposal tries opening an inspector with a click or Enter. It includes the amount, fee where relevant, wallet impact, compartment, timestamp, status and a local label editor. In Gallium I would keep a route to the full transaction visualization and any applicable fee actions. If the existing dialog already answers these questions, keep it and focus on making it easy to discover.

## Try the proposal

Open [history-proposal.html](history-proposal.html) in a browser. It works offline. The first view is also available as a [PNG](history-proposal.png).

1. Select **2 pending transactions** to see an incoming and an outgoing payment. Clear the filter to restore the running balance.
2. Open **Transfer to savings** and compare the amount moved with the wallet change. Edit the label and search for the new wording.
3. Switch between **Detailed** and **Compact**. Filter by compartment, then inspect **Replaced** or **Conflicted** under **Filters**. The wallet summary stays global.
4. Try the chart ranges, hover over a balance step, and switch the display unit. The sample data ends on 1 January 2027.

The demo uses 61 fictional rows and placeholder identifiers. Its simplified available balance treats frozen funds and pending receipts as disjoint and accounts for pending debits in the total. It uses fixed day counts for the ranges and an illustrative confirmation scale. It does not model real coin eligibility, all replacement or cancellation cases, historical compartment accounting or device capabilities. Label edits last until reload. It has no wallet connection, signing, broadcasting or fee-bumping capability.

## What I would tackle first

1. Check the chart endpoint against the balance and axis at several sizes. Make the scope of the dashboard explicit.
2. Lead with total and available funds. Give pending and problematic payments a clear route to inspection.
3. Lead each transaction with its meaning. Preserve exact amounts, confirmation counts and running balances. Carry Send’s distinction between transferred value and wallet impact through to History.
4. Add ranges, filters and density preferences. Decide how much transaction detail belongs on the page after inspecting the existing dialog.

**Outside this assessment:** installation and updates, wallet creation and recovery, backup verification, receiving and address checks, constructing or signing a real payment, network confirmation, resolving a stuck or failed payment, device or password loss, adding cosigners and migrating a funded wallet. I did not test Gallium’s chart, balances, filtering or fee actions against real wallet data.
