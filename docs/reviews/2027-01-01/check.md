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
