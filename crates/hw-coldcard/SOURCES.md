# Where each fact is from

The protocol is read from Coldcard's own firmware
(https://github.com/Coldcard/firmware, 8ba875b) and Coinkite's client
(https://github.com/Coldcard/ckcc-protocol, 650c54b). Both are MIT with the
Commons Clause: read, and none of their code is here. Files are below
`shared/` of the firmware unless named otherwise; `:` is followed by the line.

## Reports and encryption (`link.rs`)

| Fact | Source |
|---|---|
| HID, vendor `d13e`, product `cc10`; reports of 64 bytes, report number 0 | `ckcc/protocol.py`, `ckcc/client.py` |
| The first byte: how many follow, `40` encrypted, `80` the last; an empty one resets | `usb.py:187`, `usb.py:389` |
| A message is four letters and arguments, little endian, at most 2048 bytes of a file | `usb.py:934`; `ckcc/constants.py:34` |
| `ncry` 1: a public key each way; the session key is SHA-256 of the shared point's two coordinates; AES-256 counter mode from 0, the same key both ways | `usb.py:808`; libngu's `k1.c` |
| `ncry` 2 and 3 bind it to that session until it restarts | `usb.py:808` |
| `mitm`: the master key signs the session key | `usb.py:872` |
| The replies `okay`, `biny`, `asci`, `int1`, `mypb`, `smrx`, `strx`, `refu`, `busy`, `err_`, `fram` | `usb.py:389`, `usb.py:650`; `ckcc/protocol.py` |

## Commands (`lib.rs`)

| Fact | Source |
|---|---|
| USB is off on a new one, and on only after its PIN | `ftux.py:14`; `actions.py:969` |
| `blkc`: `BTC`, `XTN`, `XRT` | `usb.py`, `chains.py` |
| `xpub` with a path, only encrypted | `usb.py:1029` |
| Paths of at most 12 steps | `utils.py:298` |
| `show`, and the numbers of the address formats | `usb.py:598`; `ckcc/constants.py:98` |
| `p2sh`: the script, then each key's fingerprint and path in the script's order | `usb.py:564`; `multisig.py:538` |
| `upld`, `stxn` (flags 0: signatures only), then `stok` until there is a result, `dwld` of file 1 | `usb.py:633`, `usb.py:650`, `usb.py:890` |
| Transactions of at most 2 MB (Mk4, Mk5, Q) | `ckcc/constants.py:51` |
| A fee above 10 % is refused by default; taproot is not signed | `psbt.py:68`, `psbt.py:938` |
| `smsg`, then `smok`; plain text of 2 to 240 characters, no three spaces in a row | `usb.py:553`; `msgsign.py:265` |
| `msck`: whether it has a multisig of M, N and these fingerprints, combined | `multisig.py:340` |
| `enrl`: a text file of name, policy, format, paths and keys, over 100 and at most 4000 bytes | `usb.py:610`; `multisig.py:646` |
| Names of 1 to 20 characters; a second multisig of the same name is not kept | `multisig.py:795`, `multisig.py:395` |
| At most 15 keys, each of another wallet | `ckcc/constants.py:63`; `multisig.py:149` |
| Once decided, the request to keep one is gone; a refusal is readable for two seconds | `auth.py:1500` |
