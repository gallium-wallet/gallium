# Addresses, Coins and Compartments — Astra’s tenth impressions

**1 January 2027 · Design feedback for discussion.** I reviewed the author’s three screenshots and read relevant parts of `crates/gui/ui/addresses.slint`, `coins.slint`, `compartments.slint`, `crates/gui/src/app.rs`, `crates/gui/src/app/send.rs`, `crates/core/src/wallet.rs` and `crates/core/src/builder.rs`. The repository was at `bf3c688` when I wrote this up. I did not run Gallium or test these workflows. The layouts are proposals. Names and counts in examples are fictional; addresses, identifiers, QR contents and financial figures from the screenshots are omitted.

**I would start with Compartments, then Coins, then Addresses.** Compartments explains why Gallium keeps funds separate. Coins is where I decide exactly which funds to spend together. Addresses is where I can trace those funds back to a payment destination. The three pages become much easier to understand when I can follow the same funds between them.

I would keep these pages more technical than Receive or History. Someone inspecting derivation paths or choosing individual transaction outputs needs precision and a dense table. The chief difficulty I see is working out the scope and consequences of an action. Does it affect one address, all its coins, the highlighted row or my entire selection? Does it send bitcoin? Will Gallium select these coins together next time?

## 1. Addresses

### Finding an address again

I might come here to find an address I gave someone, check whether a payment arrived, look up a label, spend a remaining balance, verify a derivation path or locate change from an earlier payment. The current table leads with **Keychain** and **Path**, followed by **Address**, **Compartment**, **Txs**, **Balance**, **Label** and **Type**. That order suits a derivation check. For most of my other visits, the first thing I want to recognize is the address or its label.

I would borrow the two-line treatment from History:

```text
[Receiving] [Change]

[All compartments ▾] [Search address or label       ] [All addresses ▾]

Address / Label       Compartment    Transactions   Balance (BTC)   Derivation
─────────────────────────────────────────────────────────────────────────────
Monthly payment       ● Personal          3           [amount]      [path]
[address]                                                           Native SegWit

[address]             ● Personal          0           [amount]      [path]
                                                                    Native SegWit

Savings deposit       ● Savings           1           [amount]      [path]
[address]                                                           Taproot
```

For a labeled address, give the label the first line and keep the address in monospace underneath. An unlabeled address can stand on its own. Preserve the complete address wherever practical, sortable columns and resizable widths.

I would try grouping the account, script type and derivation path, then check the result with two accounts of the same type, multisig and imported addresses. **Native SegWit** alone cannot distinguish two accounts. If grouping obscures the keychain identity or makes sorting awkward, keep a separate account column.

### Receiving, change and address status

Move **Receiving / Change** to the beginning of the page. That choice defines the collection I am browsing. On Change, a short explanation would help someone wondering why the wallet contains addresses they never issued:

> Change addresses receive bitcoin returned to this wallet when you make a payment.

That also gives someone who just saw **Change → Personal** in the transaction graph a clue about where to look next.

I would add a status filter with **All addresses**, **With balance**, **Previously used**, **Never used**, **Frozen** and **Watched**, where applicable. **With balance** would be my first choice after restoring a wallet with a long history. A zero balance alone tells me very little about prior use. An address may have received and spent bitcoin many times. Keep the transaction count visible.

### Looking farther ahead

**Show unused lookahead** assumes familiarity with deterministic wallet discovery. I would try **Show additional unused addresses**, with a short explanation:

> Gallium derives addresses ahead of time to look for payments. This shows the extra addresses it has prepared.

Keep *lookahead* in a tooltip for people who know the term. Check that the wording distinguishes these addresses from any already shown to the owner but still unused.

The **Load 10 more addresses** button does more than reveal another page of results. In `App::more_addresses`, Gallium calls `Wallet::derive_more` for the selected receiving or change branch. That extends each applicable account. When the set grows, Gallium shows unused addresses, clears the search and switches back to all compartments.

I would make the branch and scope explicit: **Derive 10 more receiving addresses**, **Derive 10 more change addresses** or **Derive 10 more per account**. If I was looking at a filtered list, tell me why the results suddenly include other compartments. Where practical, preserve the search and give me a way to show the new addresses.

Keep the existing recovery warning close to this control when it applies:

```text
[Derive 10 more addresses]

⚠ Recovery from seed
  A restored wallet normally searches 20 unused addresses ahead.
  Payments to later addresses may require extending that search.
```

The reassuring part of the current wording is worth keeping: the coins are still there even if a restored wallet has yet to discover them. I would continue issuing ordinary payment addresses through Receive.

### Give the selected address a proper inspection area

The existing bottom area already brings together the address, extra information, label editor, Signer and spending action. I would give it enough structure to carry details that are difficult to read in narrow columns:

```text
Receiving address                                              ● Personal

[complete grouped address]                                         [Copy]

Balance          Transactions      Account / type          Derivation
[amount] BTC     [count]           [account]               [full path]
                                   Native SegWit

Label  [Monthly payment                                      ] [Save]

[Show on signer] [Verify on device] [Transactions…]       [Spend from…]
```

Show device verification where supported. A clickable QR thumbnail could follow the convention in the transaction graph. I would keep Signer and device verification distinct, even where the same address is visible in the app.

### Make multiple selection unmistakable

The Spend button already changes its wording for multiple addresses. The label callback in `app.rs` saves against one selected ID, and **Show on signer** also targets one address. If I have selected several rows, I could easily misread the scope of those adjacent actions.

I would switch the panel to a selection summary:

```text
4 addresses selected

Combined balance          Coins             Compartments
[amount] BTC              [count]           [count]

[Clear selection]                              [Spend from 4 addresses…]
```

I would hide single-address label editing during multiple selection. If an individual operation remains available, name its target explicitly, for example **Show highlighted address on signer**. Keep the keyboard selection hints discoverable.

### Group the context menu by purpose

The menu already covers a remarkable range of operations. I would group the applicable ones like this:

```text
Show on signer
Verify on [device]
Copy address
────────────────────────────
Transactions…
Receive to this address
Spend from this address…
────────────────────────────
Freeze address
Assign to compartment       ▸
────────────────────────────
Sign / verify message…
Export private key…
```

If I deliberately choose **Receive to this address** for a previously used address, I would want a quiet explanation on Receive:

> This address has been used before. Receiving another payment here can link those payments.

I would keep deliberate reuse possible without a recurring confirmation dialog. Keep private-key export for eligible addresses visually separate from ordinary public-address copying, preserve the Signer boundary and make the number of affected addresses explicit for multi-address operations.

## 2. Coins

This is where I would spend the most time on interaction design. Exact coin control is valuable precisely because I can decide which outputs to spend together. I need to see what I have assembled, whether it can be spent and which relationships a payment could reveal.

### Explain the unit of selection

Someone with a fraction of a bitcoin may be surprised to find dozens of coins here. A short introduction would be enough:

> Each coin is an individual amount of bitcoin received by your wallet. You can choose which coins to spend, freeze them or assign them to compartments.

An optional explanation can introduce *unspent transaction output (UTXO)*. I would keep the table close to the top.

### Separate browsing from acting on a selection

The current toolbar presents **Select all**, **Clear**, **Freeze**, **Unfreeze**, the destination compartment, **Move** and **Spend selected…** together. Most require a selection. Meanwhile, the selected value appears in a muted summary beside the filters. When I am assembling inputs, that value is often the most important number on the page.

With no selection, I would concentrate on finding coins:

```text
Coins

[All compartments ▾] [Search address, label or outpoint ] [All coins ▾]

[Select all visible]                              36 coins · [amount] BTC
```

Once I select something, show the amount and the available actions together:

```text
4 coins selected                                             [amount] BTC
● Personal · All confirmed

[Clear] [Freeze] [Assign to compartment ▾]             [Spend selected…]
```

I would also try a modest summary, especially if there are frozen funds:

```text
Available to spend          Frozen                     Selected
[amount] BTC                [amount] BTC               [amount] BTC
[count] coins               [count] coins              [count] coins
```

Make the scope clear when filtering. `refresh_coin_selection` sums the face values of selected outputs found in the wallet. If the selection includes unavailable coins, distinguish its total from the amount eligible for spending. Check availability against Send’s actual rules. There is no need to repeat the History dashboard here.

### Help me recognize where a coin came from

The current columns include **Compartment**, **Amount**, **Address**, **Conf.**, **Type** and **Notes**. When choosing inputs I often remember a customer payment, a withdrawal, a consolidation or change from another payment. I rarely remember the address by sight.

```text
    Coin / Address          Compartment    Amount (BTC)    Status       Type
────────────────────────────────────────────────────────────────────────────
☐   Monthly payment         ● Personal      [amount]       ✓ [count]    SegWit
    [address]

☐   Change                  ● Personal      [amount]       ✓ [count]    SegWit
    [address]

☐   Savings deposit         ● Savings       [amount]       ❄ Frozen     Taproot
    [address]
```

Identify change where known. Use transaction and address labels carefully: several coins can arrive at one labeled address for different reasons. Make the source of a label discoverable. Keep exact confirmation counts available even when another status takes precedence, and retain useful notes.

### Follow a coin back to its transaction

The first action I would add is **View transaction…**. Gallium already has a full transaction window with a graph. Opening the transaction that created the coin and highlighting the corresponding output would answer many questions immediately.

If a separate coin inspection view proves useful, I would keep it small:

```text
Coin
[amount] BTC                                      ✓ Confirmed

Compartment          Personal
Received             [date and time]
Address              [complete address]
Address label        Monthly payment
Address type         Native SegWit
Derivation           [path]
Confirmations        [count]
Created by           [transaction ID]                   [Copy]
Output index         [index]

[View transaction…]  [Show address…]            [Spend this coin…]
```

Keep **Copy outpoint** available. I would like to follow a transaction to one of my outputs, inspect its address, then return to the same selected coin. Starting from an address, I would like to see its unspent coins and open the transaction behind each one.

### Explain why a coin is frozen

In `Wallet::set_frozen`, a coin remains frozen if its address is frozen, even after its individual freeze is removed. Imagine selecting a frozen coin, pressing **Unfreeze** and seeing the same snowflake afterward. I would wonder whether my action took effect.

Distinguish **Frozen**, **Address frozen** and **Coin and address frozen**. For an inherited freeze, offer **View frozen address…**. If there is a direct **Unfreeze address…** action, explain that it affects other coins at that address too. Never silently broaden the scope of a coin action.

> Frozen coins are excluded from spending in Gallium. Freezing is a local wallet setting. Another wallet with the necessary keys can still spend them.

Both toolbar buttons currently depend on whether anything is selected. I would adjust them to the selection:

| Selection | Suggested controls |
|---|---|
| Individually unfrozen, with unfrozen addresses | Freeze |
| Individually frozen | Unfreeze; explain any address freeze that will remain |
| Mixed individual states | Freeze / Unfreeze, with affected counts |
| Frozen through the address alone | Explain why and offer to inspect the address |
| Nothing selected | Hide selection actions |

### Explain what “Move” does

`App::coins_move` calls `Wallet::set_utxos_compartment`. This records a local assignment. Looking at a destination selector beside **Move**, I might wonder whether I am about to send bitcoin, pay a fee or change which keys control the funds.

I would use **Assign to compartment…** or **Change compartment…**:

```text
Assign 4 coins to a compartment

Current compartment       Personal
New compartment           [Savings ▾]

This changes how Gallium organizes and selects these coins.
No bitcoin is sent and no network fee is paid.

                                    [Cancel] [Assign]
```

The privacy consequence matters too. Reassignment changes which other coins Gallium may select alongside these in the future. It cannot erase a relationship already visible on the blockchain.

| Operation | Consequence |
|---|---|
| Assign a coin | Changes its local spending group independently of its address. |
| Assign an address | Changes its group and that of coins without individual assignments. |
| Send bitcoin to yourself | Creates an on-chain transaction when broadcast. |
| Spend across compartments | Can reveal a link between funds previously kept separate. |

### Mixed selections and hidden rows

Keep the existing warning when a selection spans compartments. I would show the composition alongside it so the owner can spot an accidental inclusion:

```text
⚠ Coins from 2 compartments selected

● Personal                  3 coins             [amount]
● Savings                   1 coin              [amount]

Spending these coins together can reveal that they belong
to the same wallet.

[Clear selection]                              [Spend selected…]
```

Preserve the explicit `MIX` confirmation in the spending workflow. The early warning helps me correct the selection. The later confirmation asks me to approve the link deliberately.

Use **Select all visible** if that matches the actual scope. I would test selecting coins, changing compartments and hiding frozen rows. If selected coins can remain hidden, show the count and a way to find them:

```text
6 coins selected · 2 hidden by filters
[Show selected] [Clear selection]
```

Clearing selection consistently on a scope change is another option. I have not verified which selections survive each filter change. Before proceeding to Send, I want to be able to account for every input.

### Preserve exact manual control

Keep all four ways into a payment. Each starts with a different intention:

| Starting point | What I have decided |
|---|---|
| Send | I want to pay someone. |
| Coins | I want to spend these exact outputs. |
| Addresses | I want to spend funds received here. |
| Compartments | I want to spend from this group of funds. |

When I start with exact inputs, preserve them through Send and Review. Explain any reason the payment cannot be built from that selection before changing it.

## 3. Compartments

This is the feature I think Gallium undersells most. It influences receiving, coin selection, change, spending and privacy. The page gives considerable space to names and colours, while some of the most useful everyday actions live in a context menu.

### Explain why I might create one

The existing introduction makes the separation rule prominent. I would qualify the sentence about change always returning to its source: after a deliberate mixed spend there can be several source compartments. For the ordinary case I would write:

> **Keep different sources of bitcoin separate.** Gallium normally spends coins from one compartment at a time and returns change to that compartment. Combining compartments requires your explicit approval and can link them on the blockchain.

Under **How compartments work**, explain that I can receive directly into a compartment, that automatic selection keeps groups separate, and that I can assign individual addresses or coins without sending bitcoin. Explain that compartments are local spending groups within the wallet. Creating one gives me no independent recovery secret or separate cryptographic control. For a deliberate mixed spend, show where change will actually go in Review.

### Put the everyday actions beside the balances

`compartments.slint` already offers **Receive…**, **Send from here…**, **Show coins** and **Show history** in the context menu. Double-clicking a row opens Coins. I would retain those shortcuts and bring the actions into the selected compartment’s panel. **Show addresses** would be a natural addition given the existing address filter.

```text
Compartments                                              [+ New compartment]

Keep different sources of bitcoin separate.
Gallium normally spends from one compartment at a time.
[How compartments work ▸]

Compartment          Confirmed      Pending       Frozen       Coins       Total
────────────────────────────────────────────────────────────────────────────────
● Personal           [amount]       [amount]      [amount]       12       [amount]
● Savings            [amount]       [amount]      [amount]        5       [amount]
● Business           [amount]       [amount]      [amount]        8       [amount]

● Savings                                                  [Edit compartment…]

Available to spend              Frozen                     Total
[amount] BTC                    [amount] BTC               [amount] BTC

[Receive here…] [Send from here…]   [Show coins] [Show addresses] [Show history]
```

Keep the table for comparing many compartments. The selected panel should make the destination of each action obvious. When I follow **Show history**, I would expect the ledger to be filtered to that compartment and any wallet-wide totals to be clearly identified.

### Explain the accounting categories

In `wallet.rs`, `Balance::spendable()` adds confirmed and unconfirmed values, and `Balance::total()` adds frozen value to that sum. Watched value is tracked separately. A frozen coin can have many confirmations, yet the table accounts for its value separately from the Confirmed column. I could easily read Frozen as an overlapping subtotal and misunderstand the arithmetic.

I would try a group heading or column tooltips:

```text
                 Unfrozen funds
              ┌─────────────────────┐
Compartment    Confirmed    Pending     Frozen     Coins     Total
```

If the panel shows **Available to spend**, check it against History and the rules Send applies to unconfirmed, watched and otherwise ineligible funds. **Confirmed** and **Available** answer different questions. I would keep the unit visible and make clear whether watched funds contribute to a displayed total.

### Create and edit in one place

I would replace the permanently visible creation field with **+ New compartment**:

```text
New compartment

Name
[                                             ]
For example: Savings, Personal or Business.

Colour
● ● ● ● ● ● ● ● ● ● ● ● ● ● ●    [Custom…]

Preview
● Savings

Gallium keeps these coins separate during automatic selection.

                              [Cancel] [Create compartment]
```

Use the same native dialog for **Edit compartment…**, prefilled with the current name and colour, with **Cancel** and **Save**. Keep arbitrary hexadecimal colours under **Custom…**. The owner can choose the name and colour together, and the main page can concentrate on balances and navigation. I would leave categories entirely up to the owner.

### Keep colours consistent

Carry the same swatch and name through Compartments, Coins, Addresses, Receive, Send, manual selection, Review, History and the transaction graph. A small **● Savings** marker can connect the whole journey. Always keep the name beside the colour. Similar colours, colour vision differences and a deliberately red compartment should never make ownership or warnings ambiguous. Use separate symbols and text for warnings.

### When there is only one compartment

This is a useful moment to explain the feature without requiring setup:

```text
● Default
[balance] BTC

All your coins currently belong to one compartment.
You can keep different sources of bitcoin separate when spending.
For example, you might keep personal payments separate from business income.

[+ New compartment]                 [How compartments work ▸]
```

A single compartment is a perfectly reasonable long-term choice. I would avoid repeatedly prompting someone to add more.

### When an address and its coins disagree

`Wallet::set_address_compartment` changes the address assignment and recomputes the wallet. Coins with their own assignments retain them. `set_utxo_compartment` and `set_utxos_compartment` allow individual overrides. This flexibility explains how the same address can appear under Personal while a coin received there appears under Savings.

Where that happens, I would make the exception visible in the address panel:

```text
Address compartment       ● Personal

Coins
● Personal                2 coins
● Savings                 1 coin

One coin has an individual compartment assignment.
[Show coins]
```

This would also explain why reassigning the address can leave a coin in its existing compartment. When showing the related coins, include the individually assigned ones even if a compartment filter would otherwise hide them, and make the scope clear.

## 4. Following the same payment through Gallium

| Page | What I am looking at | Question it answers |
|---|---|---|
| History | Transactions | What happened? |
| Addresses | Payment destinations | Where was bitcoin received? |
| Coins | Unspent outputs | What can I spend? |
| Compartments | Local spending groups | Which funds should stay separate? |
| Send | Payment construction | What do I want to pay? |
| Receive | Payment destination creation | Where should someone pay me? |

Imagine a customer paying into a fictional Business compartment. I would like to be able to follow this sequence without memorizing an address:

```text
Receive              Receive into ● Business
History              ↓ Customer payment · ● Business
Transaction          From outside your wallet → To your wallet · ● Business
Addresses            Customer payment · [address] · ● Business
Coins                ☐ Customer payment · ● Business · [amount]
Compartments         ● Business · [amount] BTC · [Show coins]
Send                 Spend from ● Business
Review               From Business ─┬→ Sent to recipient
                                    └→ Change → Business
```

The transaction graph is especially valuable here. It shows how a payment becomes an output, how that output can later become an input, and where the change goes. Links between the corresponding rows would make the wallet easier to understand through ordinary use.

## 5. What I would preserve

- **Precision:** complete addresses, derivation paths, keychain identity, script types, exact amounts, confirmation counts and outpoints.
- **Desktop operation:** dense native tables, resizable columns, sortable address columns, keyboard navigation, multiple selection, context menus and direct actions. I would keep the tables even for a very large window. The author enlarged the windows to show their contents; the extra space is irrelevant to this assessment.
- **Spending control:** exact manual inputs, direct spending from Coins and Addresses, separate coin and address freezes, individual compartment assignments, automatic isolation and explicit `MIX` confirmation.
- **Verification and recovery:** Signer and hardware verification, additional address derivation, the recovery gap warning and the private-material boundary.
- **Recognition:** compartment colours and names, custom hexadecimal colours and clickable QR thumbnails wherever already present.

## 6. Priorities

These are my design preferences for discussion. The author decides which suggestions to take forward.

| Priority | Page | What I would change |
|---|---|---|
| High | Coins | Emphasize selection value and scope, including hidden rows and mixed compartments. |
| High | Coins | Distinguish coin freezes from address freezes and explain what unfreezing will affect. |
| High | Coins | Make the local nature and future spending consequences of reassignment explicit. |
| High | Compartments | Explain isolation and mixing, then expose Receive, Send, Coins and History actions. |
| High | Addresses | Make the scope of single-address and multiple-address actions unmistakable. |
| Medium | Addresses | Pair labels with addresses, improve the inspection panel, clarify lookahead and add With balance. |
| Medium | Coins | Add search and status filters, identify change and meaningful labels, and open originating transactions. |
| Medium | Compartments | Move creation and editing into dialogs and clarify how frozen funds contribute to totals. |
| Medium | All three | Connect related transactions, outputs, addresses and compartments directly. |
| Lower | All three | Consider additional filters, adjustable density, an address QR thumbnail, a coin inspector, first-use examples and more derivation help. |

## 7. Overall assessment

These judgments concern the interfaces I have seen. The functionality column reflects the range of operations presented, without rating their implementation correctness.

| Page | Functionality | Presentation | Discoverability |
|---|---|---|---|
| Wallet Information | Excellent | Excellent | Excellent |
| Receive | Excellent | Excellent | Excellent |
| Send | Excellent | Excellent | Excellent |
| History | Excellent | Excellent | Very good |
| Transaction inspection | Excellent | Excellent | Very good |
| Addresses | Excellent | Good | Moderate |
| Coins | Excellent | Functional | Moderate |
| Compartments | Very good | Functional | Limited |

**Compartments deserves the largest structural change. Coins needs the most attention to interaction. Addresses needs refinement.** I would work in that order. Once the owner understands the separation rule, coin selection can explain its consequences, and the address panel can explain the occasional exception.

The most encouraging discovery was how often the operation I wanted already existed. I wanted to receive into a compartment and inspect its history; both are in the context menu. I wanted to spend from several addresses; the selected-address panel already supports it. I wanted to keep one coin separate from others received at the same address; the wallet already models that distinction. Making those capabilities easier to find and predict would do a great deal for someone managing individual outputs for the first time.

**Outside this assessment:** I did not evaluate installation or release verification, wallet creation, backup or restoration, actual receiving and device verification, signing or broadcasting, fees and stuck payments, device or password loss, moving to a new computer, adding hardware or multisig participants, updates or migration to another wallet. I did not exercise selection persistence, filtering, freeze transitions, compartment reassignment, address discovery or accounting in a running build. The recovery and spending examples above describe the interface questions I would check in those workflows.
