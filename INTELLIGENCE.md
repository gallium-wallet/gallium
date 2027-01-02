# Address intelligence

Gallium can mark addresses it finds on a list: an exchange, an address under
sanctions, a known scam, or your own notes about who is who. The marks appear
in the explorer, in the window of a transaction, and in the review before you
sign.

**This is optional.** Gallium comes with no lists, and works the same without
them.

**Every lookup happens on your computer.** A list is a file on your disk, and
Gallium only reads it. No server, website or company is asked about an
address because of a list. The one time anybody else is involved is when
*you* download a list: whoever you download from sees that you did, as with
any download. Gallium itself never downloads or updates a list.

## Set it up

1. **Get a list.** Ready-made ones are on the
   [releases page](https://github.com/gallium-wallet/gallium/releases), under
   "Address lists". Take only those you want; each is a file of its own. You
   can also [fetch them from their sources](#fetch-the-lists-yourself) or
   [make your own](#make-your-own-list).
2. **Put the file into the `intelligence` folder** in Gallium's settings
   folder. Settings → Address intelligence shows the exact path, with a button
   to copy it. Usually it is:

   | System | Folder |
   |---|---|
   | macOS | `~/Library/Application Support/Gallium/intelligence` |
   | Windows | `%APPDATA%\Gallium\intelligence` |
   | Linux | `~/.config/Gallium/intelligence` |

   On macOS, choose Go → Go to Folder… in the Finder and paste the path. On
   Fedora, copy the file there instead of moving it: a moved file keeps the
   security label of the folder it came from, and SELinux then keeps Gallium
   from reading it. If you moved it already, run
   `restorecon -R ~/.config/Gallium/intelligence`.
3. **Open Settings → Address intelligence.** The list is there and in use. If
   Settings was open already, press "Look again".

## Choose what each list does

Each list has its own settings, kept when you press Save:

- **Use**: turns the list on or off.
- **Colour**: red, orange, yellow, blue, purple, pink or grey. Green is taken:
  it marks your own addresses.
- **Warn**: puts a ⚠ on the mark, and a warning in the review of a payment and
  in the transaction's window.

A list suggests a colour and whether to warn; you decide. **A warning never
stops you from signing or sending.** The warnings are shown by the app, not on
Gallium Signer's screen.

A window that is already open keeps the lists it was opened with.

## The lists

These can be fetched. Only Bitcoin addresses are in them.

| File | What is on it | Warns | License |
|---|---|---|---|
| `restricted-us.db` | US sanctions: OFAC's SDN list | yes | public domain |
| `restricted-uk.db` | The UK Sanctions List | yes | Open Government Licence v3.0 |
| `restricted-il.db` | Seizure orders of Israel's NBCTF, through OpenSanctions | yes | CC BY-NC 4.0, non-commercial use only: not offered for download, fetch it yourself |
| `exchanges.db` | Exchanges | no | see below |
| `ransomware.db` | Ransomware payments | yes | see below |
| `scams.db` | Scams, most of them blackmail by e-mail | yes | see below |
| `crime.db` | Hacks, darknet markets, financing of terrorism and extremism | yes | see below |
| `mixers.db` | Mixing services and CoinJoin transactions | no | see below |
| `mining.db` | Mining pools | no | see below |
| `services.db` | Other known services and companies | no | see below |

Where it says "see below", the data is collected by
[wallet-attribution](https://github.com/prettydeath/wallet-attribution) from
several sources, each with its own license; its README names them.

**What a list cannot tell you:**

- An address on no list is not known to be safe. Almost all of the exchange
  addresses belong to one exchange, and the deposit address an exchange gave
  you is most likely not among them.
- Lists are wrong at times, and go out of date. What a mark says is the
  list's word, not Gallium's.
- A mark is no legal advice.

## Update a list

Gallium does not do it, and does not remind you. Download the newer file, or
run the script again, and put it in place of the old one; the settings of a
list go by its file's name and stay. On Windows close Gallium first, as the
file is in use.

## Fetch the lists yourself

Needs Python 3.8 or newer and nothing else. Download the
[`intelligence`](intelligence) folder of this repository and run in it:

```sh
python3 fetch-lists.py --lists "FOLDER"
```

`FOLDER` is where the lists go, for example the path Settings shows. The script
downloads about 50 MB from the US Treasury, the UK government, OpenSanctions
and GitHub, which see your IP address. `--skip ID` leaves a source out:
`ofac-sls`, `uk-fcdo`, `il-nbctf`, `wallet-attribution` or `ofac-sdn`.

## Make your own list

Write a CSV file, for example in a spreadsheet, with the columns `address` and,
if you like, `name` (shown on the address) and `note`:

```csv
address,name,note
1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2,Corner shop,paid in 2024
```

Then turn it into a list, in the same [`intelligence`](intelligence) folder:

```sh
python3 csv-to-list.py contacts.csv --title "People I know" --color purple
```

Add `--warn` to have it warn. Lines that are not a valid Bitcoin address are
named and left out. Put the `contacts.db` it writes into the `intelligence`
folder. The script uses no network. A list of your own says who you deal with,
and is not encrypted: anyone who can read your files can read it.

For other programs: a list is a SQLite file with `PRAGMA user_version = 1` and
two tables. Addresses starting with `bc1` are in lower case; `info` may have
the keys `title`, `about`, `source`, `license`, `made`, `color` and `warn`
(`1`).

```sql
CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE addresses (address TEXT PRIMARY KEY, name TEXT NOT NULL,
                        note TEXT NOT NULL) WITHOUT ROWID;
```
