# Where each fact is from

The protocol is read from Keycard's own applet, `status-keycard`
(https://github.com/keycard-tech/status-keycard, Apache-2.0), at the commits
`packaging/keycard-emu/build.sh` pins: 3.1.2 (785c616), 3.2 (731314f) and
4.0.1 (37393a2). None of its code is here. `Keycard`, `Channel`, `Channel2`
and `Ident` are `KeycardApplet.java`, `SecureChannel.java`,
`SecureChannelV2.java` and `IdentApplet.java` below
`src/main/java/im/status/keycard/`; `:` is followed by the line.

## Selecting and identifying (`card.rs`)

| Fact | Source |
|---|---|
| Without a PIN, 3.x answers SELECT with its public key alone | 3.2 `Keycard:330` |
| 3.x: `A4` of `8F` id, `80` key, `02` version, `02` free places, `8E` key id (empty: no key), `8D` capabilities | 3.2 `Keycard:411` |
| 4.x: `A4` of `02` version, `8C` status, `8E`, `8D`, `8A` certificate | 4.0.1 `Keycard:416` |
| Status: `10` set up, `20` LEE keys, the low half the tries left | 4.0.1 `Keycard:124`, `Keycard:423` |
| IDENTIFY is `14`, signs the 32 bytes sent | 3.2 `Ident:13`, `Keycard:248` |
| The certificate: the card's key (33), the maker's signature (64), which of the keys it recovers to (1) | 4.0.1 `SharedMemory.java:20` |
| The maker's key | `app/storage/keys.c:22` of Keycard Shell's firmware (`keycard-tech/keycard-shell` b7c6f25, MIT) |

## The first channel, 3.x (`card.rs`, `channel.rs`)

| Fact | Source |
|---|---|
| OPEN `10`, MUTUALLY AUTHENTICATE `11`, PAIR `12`, UNPAIR `13` | 3.2 `Channel:17` |
| Pairing: SHA-256 of the pairing secret and the other's challenge, both ways; the key is that of the secret and a salt | 3.2 `Channel:229`, `Channel:267` |
| P2 `01`: a pairing for this session only, place `FF` | 3.2 `Channel:26`, `Channel:29`; 3.1.2 has none |
| Places for pairings: 100 on 3.1.2, 10 on 3.2; 6A84 when all are taken | 3.1.2 `Keycard:43`, `Channel:223`; 3.2 `Keycard:44` |
| The keys: SHA-512 of the shared secret, the pairing key and the card's salt; then the first IV | 3.2 `Channel:119` |
| Messages: AES-256-CBC, and a CBC-MAC that is the next message's IV | 3.2 `Channel:326`, `Channel:370` |
| The usual pairing password's salt and 50 000 rounds | `app/keycard/keycard.c:725` of Keycard Shell's firmware |
| The usual pairing password | `keycard-rs` (142ab91, MIT), `README.md:55` |

## The second channel, 4.x (`channel.rs`)

| Fact | Source |
|---|---|
| OPEN takes a salt and a key, answers with the card's key and its signature over the label, the salt and both keys | 4.0.1 `Channel2:73` |
| HKDF-SHA-256 with that salt, info `sc_v2_ccm`: one AES-128 key each way | 4.0.1 `Channel2:16`, `Channel2:73` |
| AES-128-CCM, a tag of 8 bytes, a counter of 13 that goes up after each reply | 4.0.1 `Channel2:145`, `Channel2:176` |
| Command `18` carries a whole command | 4.0.1 `Channel2:28` |

## PIN, keys, signatures (`card.rs`)

| Fact | Source |
|---|---|
| VERIFY PIN `20`, six digits; `63Cn` with n tries left | 4.0.1 `Keycard:524` |
| The second PIN: the same master key with another chain code | 4.0.1 `Keycard:532` |
| EXPORT `C2`, P1 `01`; P2 `01` public key, `02` with its chain code (from 3.1; on 4.x not of the master) | 3.1.2 `Keycard:83`; 4.0.1 `Keycard:1101`, `Keycard:1134` |
| SIGN `C0`, P1 `01`: the hash, then the path; `A0` of `80` key and the signature | 3.2 `Keycard:1112`; 4.0.1 `Keycard:1050` |
| P2 `03` on 4.x: BIP340, the hash, the tweak, the path | 4.0.1 `Keycard:1063` |
| At most ten steps | 3.2 `Keycard:43`; 4.0.1 `Keycard:50` |
