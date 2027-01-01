# Claude's check of Astra's eighth impressions (History)

Checked `astra-impressions-8.md` against `43cc9e8` by reading the source of
Gallium and of Slint 1.19.1, and by measuring `dist/shots/history.png` (made
from the demo wallet). The demo was clicked through in Safari on macOS 27.3.1:
the pending link, the transfer's details, Compact, hovering over the chart,
the 1M range, and opening the filters. Setting a filter, the label edit and
the sat unit were not tried. Gallium itself was not run, and nothing was fixed.

## Facts

* **The chart's end against the axis.** Confirmed by measuring, a fault in the
  drawing: C42. The hover value is right, the line is not.
* **Dashboard total and chart may count different funds.** Confirmed: watched
  coins are in the chart and the running balance, not in the total: C43.
* **Pending can add up to nothing.** Confirmed: one signed sum
  (`refresh_dashboard`), though with the number of transactions beside it.
* **The dashboard ignores the compartment filter.** Confirmed. The running
  balance is emptied while filtering or searching; its column stays.
* **An old payment is said to be confirmed twice.** Confirmed: ✓ and the count.
* **The direction is lost when there is a label.** Confirmed: the arrow is part
  of the text a label replaces (`models.rs`, `plain`, `describe`).
* **The states it lists.** Confirmed (`models::status`): replaced, cancelled,
  conflicted, not seen.
* **Click selects, double-click opens.** Confirmed; also "Details…" in the
  row's menu.

## Suggestions

| Suggestion | Where it stands |
|---|---|
| Balance as the largest text | Partly: `font-large`, beside its label |
| Available to spend | Not there. The rule Send uses can be asked per coin (`Wallet::unavailable`) |
| Hide "Unconfirmed: none"; pending in and out apart; a link to those rows | Not there |
| Chart title with unit; 1M to All; fill; dot at the end | Not there; the whole history is always drawn |
| Scope said beside the balance; "n of m" when filtering; no empty Balance column | Not there; the count is of the rows shown |
| Description first; status and confirmations in one column | Not there |
| Arrow kept with a label; "Received bitcoin" and the address below | Not there |
| "Payment to 4 recipients", "Everyday → Savings", consolidation | Not there: the first outside address; "Internal transfer"; the first compartment, or "⚠ mixed" when inputs came from several |
| Amount moved and fee told apart in the list | Not there; the fee is known (`TxSummary::fee`) unless an input's origin is not, the amount moved is not kept |
| Route to the payment that replaced this one | Partly: the description says what happened, without a link in the row |
| Fee actions easy to find | There in the row's menu and the transaction window, only where possible (`bump_options`) |
| Search by label, address, transaction ID | There; of the outside addresses only the first one paid |
| Quick filters, date, amount and status filters, Clear filters | Not there |
| Detailed and Compact | Not there; the list is of the compact kind |
| Details with amounts, fee, label and the flow | There: the transaction window; a click only selects |
| Compartment chart | Not there, and Astra advises against it for now |

**Tally, Astra:** facts confirmed 8, refuted 0.

# Claude's check of Astra's ninth impressions (the transaction window)

Checked `astra-impressions-9.md` against `69a1476` by reading the source.
Astra judged from screenshots and did not read the code.

## Facts

* **"Replaceable: yes (RBF)" on confirmed payments.** Confirmed: the field is
  the signal in the transaction, whatever became of it: C45. Beside it, the
  status is "unconfirmed, in mempool" for replaced, conflicted and unseen ones.
* **The fee of a receipt could be taken for a deduction.** Confirmed as shown:
  "Net amount" and "Fee" are two lines without a word between them.
* **The output order is the transaction's, change is labelled.** Confirmed
  (`flow_cards`); the fee comes last.
* **An unknown fee is not shown as zero.** Confirmed: "unknown (paid by
  sender)", and "?" in the graph. Who paid it is a guess.
* **An outside output of an incoming payment need not be a payment.**
  Confirmed: the graph calls each one "SENT TO", the sender's own change too.

## Suggestions

| Suggestion | Where it stands |
|---|---|
| No second, smaller window | As it is |
| "Net amount" in History | The author's too; being built |
| Label from the menu | The author's too; being built |
| "All compartments" in the dashboard; "12 of 84 transactions" | There |
| A summary on top, by direction | Not there; the review before signing has one (`SumBar`, `send::review_sums`) |
| Technical details folded, Copy transaction ID in view | Not there: the ID is the first line |
| "How Gallium learned about it" for "Origin" | Not there |
| "You don't need to subtract the fee" | Not there |
| Stronger headings in the graph | Partly: tags in small capitals |
| What became of a replaced, unseen or conflicted one, on top, with a link | Not there; History's row says it, without a link |
| Fee actions when pending | There, at the bottom, only where possible |
| Back to the same row after closing | There: a window of its own, the list stays as it was |

**Tally, Astra:** facts confirmed 5, refuted 0.

# Claude's check of Astra's tenth impressions (Addresses, Coins, Compartments)

Checked `astra-impressions-10.md` against `bf3c688` by reading the source.

## Facts

* **Selected coins may stay selected while hidden** (asked, not verified by
  Astra). Confirmed: `CoinsModel::refresh` only drops coins that are gone.
  Freeze, Move and Spend act on the hidden ones too; the count includes them,
  nothing says so. Addresses too: a selection survives a filter, a search and
  the change from Receiving to Change, and "Spend from n addresses" uses all.
* **A coin stays frozen after Unfreeze if its address is frozen.** Confirmed
  (`Wallet::set_frozen`); the row shows the same snowflake either way.
* **Move is local.** Confirmed (`set_utxos_compartment`): no transaction. The
  menu's "Move to compartment" takes only the row, also with several selected.
* **Show on signer and the label are for one address while several are
  selected.** Confirmed.
* **Loading more addresses clears the search and the compartment.** Confirmed
  (`more_addresses`), without a word.
* **Frozen is apart from Confirmed; total is all three.** Confirmed
  (`Balance`). Besides: the number of coins counts watched ones, which are in
  no amount of the table.
* **"Change always returns to the compartment it came from".** Not for a mixed
  payment: its change goes to the compartment it is paid from
  (`SendRequest::compartment`).
* **An address and its coins can be in different compartments.** Confirmed.
* **What the menus already offer.** Confirmed as listed.

## Suggestions

High and medium of Astra's table are taken into `PLAN.md`, the lower row is
not. Differently from the sketches: what is selected is shown below the
lists, as on Addresses, so that rows do not move under the pointer; account,
path and type stay columns of their own, to be sorted by.

**Tally, Astra:** facts confirmed 9, refuted 0.
