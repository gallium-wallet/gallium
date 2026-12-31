# Receive: make the current address easy to check — Astra’s seventh impressions

**1 January 2027 · Design feedback for discussion.** I reviewed the author’s Receive screenshot for a 2-of-3 vault and read `crates/gui/ui/receive.slint` and the Receive callbacks, `refresh_receive`, `recv_new` and `addr_action` in `crates/gui/src/app.rs`. I did not run Gallium, scan the QR code, follow the complete Signer or device verification routes, or receive a payment. I’ve omitted addresses, wallet identifiers and QR contents. The layout and wording below are suggestions.

I would keep the current structure. I can choose a compartment and account on the left, inspect and share the address on the right, and find earlier addresses underneath. The question I would hesitate over is **“Can I give out the address I’m looking at, or should I press New address first?”** The biggest improvement would be to answer that question beside the QR code.

## Show which address I’m about to share

The screenshot gives **New address** the strongest visual emphasis. An address is already on display, but I have to look down at the selected table row to see that it is unused. I would put **Receiving address** and a neutral **Unused** status above the QR code. A short hint could say **Use a fresh address for each payment.**

Keep the existing warning when the address has received funds and the warning about generating enough consecutive unused addresses to complicate recovery. Preserve the deliberate **New address** action. For wallets of independent private keys, keep **New key…** and the explanation that older backups lack the new secret.

“Unused” describes observed transaction activity. I might already have sent the address to someone who has yet to pay. It also says nothing about whether I compared the address with a trusted display. Avoid a green safety or verification badge based solely on the transaction count.

## Put verification beside copying

Keep the large QR and the full monospaced address grouped into short chunks. I would give them a shared white panel like the payment preview in Send. Include the account or script summary, compartment and actions in that panel so the relationship stays clear when someone selects a different row below.

Put **Copy address** and **Show on signer** next to each other. Move **Sign message…** after them or into a secondary menu. Before changing its availability, check which address types, signing protocols and devices can actually complete message signing, including the illustrated multisig configuration.

I would place a short instruction near the actions: **Compare the entire address before sharing it.** The emphasized first and last characters help recognition, but checking just those characters is insufficient.

The callback I read sends the selected address to `show_on_signer`. I did not establish what is independently derived, displayed or confirmed for each wallet type. Check that before choosing stronger wording:

- Use **Show on Gallium Signer** when that describes the display the owner will see.
- Offer **Verify on device…** where the hardware wallet can independently display the receiving address for the intended account or vault. Name the device where useful.
- For air-gapped, multisig or watch-only arrangements, explain the available comparison route and its limits. Avoid promising a device check the configuration cannot provide.

Opening a window or sending a display request cannot establish that the owner compared the address. Only show a completed check when the procedure supports that claim, and keep any result tied to the exact address and method checked.

## Keep the wallet name and account description

The author clarified that the wallet’s chosen name happens to describe its spending rule. That explains the apparent repetition in the selector. **I withdraw my earlier suggestion to fix the repetition.** Preserve the user’s name and the generated description; there is no need to detect similar wording.

For deterministic wallets, consider **Account** as the field label when the selector chooses among keychains. Two accounts can use the same script type. Retain **Address type** where the user is choosing the script type for a new independent key.

If larger vaults make the selector hard to read, keep enough information to distinguish accounts and move the full list of fingerprints into **Address details**. That disclosure could also show the script type, receiving index, compartment and applicable key origins. Keep fingerprints visible wherever they are needed to tell otherwise similar accounts apart.

## Clarify which address receives the label

The same field labels a newly generated address and edits the selected one. In the callbacks I read, selecting an earlier row loads its label. `recv_new` then applies a nonempty field to the new address. Changing the compartment or account clears the current address without explicitly clearing the label in that callback.

For example, I might select an old invoice to check whether it was paid, then click **New address** for another customer. The previous invoice label could follow me. Sometimes I want to reuse a label; I want to know which address I am editing either way.

I would keep the efficient single field and make its two uses clear:

- Label it **Label (optional)** and add **Only visible in this wallet. The QR code contains the address alone.** Use that explanation for the current address-only QR.
- Use **Update label** for the selected address. Enable it when the value differs from the saved label, including when clearing a saved label.
- Distinguish a label loaded from a previous row from one deliberately typed for a new address. Avoid silently carrying a previous customer’s label into a new address, especially across compartments. Preserve deliberate edits or explain when they will be cleared.
- Keep Enter and the visible update action consistent. Check that selecting another row, changing accounts and generating an address all leave the field, selected row and QR showing the same intended context.

## Find an earlier payment request

Keep the compartment-specific list, newest first. It lets me find an address from yesterday without leaving Receive. I would call it **Receiving addresses · [compartment]**. The code lists revealed addresses; Gallium may have no evidence that I actually gave one to anyone.

Move the label closer to the start of the row. **Address · Label · Type · Activity** would keep the address prominent and give invoice names more visibility. **Activity** accommodates both “Unused” and transaction counts. If space is tight, put the label first.

For larger wallets, consider a search field for labels and addresses. `refresh_receive` takes the newest 500 revealed receiving addresses for the compartment. When older entries are omitted, say **Showing the 500 most recent receiving addresses** and give a route to older entries where available. Make the search scope explicit.

## Suggested layout

```text
Receiving into                         Receiving address             Unused

Compartment   [Choose compartment ▾]   [ QR ]  [Full grouped address]
Account       [Choose account     ▾]           [Script · policy · compartment]
Label         [Who is paying, what for]        [Copy address] [Show on signer]
Only visible in this wallet.                   Compare the entire address
                                               before sharing it.
[New address] [Update label]                   ▸ Address details
                                               [Sign message…]

Receiving addresses · [compartment]                [Search labels or addresses]
Address                         Label                    Type       Activity
```

The left side prepares an address; the right side shows exactly what the payer will receive. This borrows the relationship between controls and preview from Send while keeping Receive a short operation.

## Optional separate feature: request an amount

If payment requests are wanted, consider a collapsed **Request a specific amount** section with an amount, unit and optional public message. Keep the address-only QR as the default. When a request is active, show the amount beside the QR and distinguish **Copy payment request** for the Bitcoin payment URI from **Copy address** for the address alone.

Keep the private wallet label out of the shared request. Explain which text the payer will see. A requested amount does not establish that a payment arrived, and checking the address on a device does not establish that the requested amount was checked. This is optional work independent of the visual refinements.

## What I would address first

1. Confirm what **Show on signer** establishes for each supported route. Place it beside **Copy address** and show the current usage state beside the QR.
2. Clarify label editing and carry-over. Check the transition from an earlier labelled address to a new address in another compartment.
3. Give the QR, address and actions a shared panel. Keep the selector wording intact unless real account lists become difficult to distinguish.
4. Improve the history columns and make the list limit visible when relevant. Consider search and payment requests separately.

**Outside this assessment:** installation and updates, wallet creation and restoration, actual backup recovery across an address gap, hardware or Signer verification, message signing, first receipt and synchronization, sending and fees, payment failures, loss of a device or password, adding signers and migration to another wallet.
