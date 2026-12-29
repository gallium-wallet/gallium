# Where each fact is from

`sdk/` is Tangem's Android SDK, `tangem-sdk-android` at commit 00fd1a0
(2 July 2025), under the MIT license: https://github.com/tangem/tangem-sdk-android/tree/00fd1a0171fc0f16d505f8272e9910613299f9f6
None of its code is here, only its license (`sdk/LICENSE`). "The author": measured
on, or decided for, Gallium's author's own card.

Paths are below `sdk/tangem-sdk-core/src/main/java/com/tangem/` unless they
start with `android/` (`sdk/tangem-sdk-android/src/main/java/com/tangem/sdk/`)
or `test/` (`sdk/tangem-sdk-core/src/test/java/com/tangem/`). `:` is followed
by the line: the fact itself, or the start of the function that shows it.

## APDUs (`session.rs`)

| Fact | Source |
|---|---|
| SELECT is `00 A4 04 00 08`, without Le | `common/apdu/Apdu.kt:14` |
| The applet's id, `A000000812010208` | `common/apdu/Apdu.kt:19` |
| It is selected at the start of a session | `common/core/CardSession.kt:158`, `common/core/CardSession.kt:422` |
| A card that takes the SELECT answers 9000, another does not | ISO 7816-4 (the SDK does not look at the answer) |
| Class 00 | `common/apdu/CommandApdu.kt:84` |
| INS, P1, P2, length always as `00 hi lo`, data; no Le | `common/apdu/CommandApdu.kt:46`, `common/apdu/CommandApdu.kt:58` |
| P1 and P2 are 0 when not encrypted | `common/apdu/CommandApdu.kt:40` |
| READ is F2 | `common/apdu/Instruction.kt:10` |
| SIGN is FB | `common/apdu/Instruction.kt:19` |
| OPEN SESSION is FF | `common/apdu/Instruction.kt:22` |

## Status words (`session.rs`, `mod sw`)

| Fact | Source |
|---|---|
| 9000 done | `common/apdu/StatusWord.kt:10` |
| 6A86 bad parameters | `common/apdu/StatusWord.kt:11` |
| 6985 bad state | `common/apdu/StatusWord.kt:13` |
| 6D00 no such command | `common/apdu/StatusWord.kt:24` |
| 6982 needs encryption | `common/apdu/StatusWord.kt:25` |
| 9789 a security delay is running | `common/apdu/StatusWord.kt:26` |
| 6A88 no such wallet | `common/apdu/StatusWord.kt:29` |
| 6AF1 bad access code | `common/apdu/StatusWord.kt:30` |
| 6AF2 bad passcode | `common/apdu/StatusWord.kt:31` |
| 6AF1 and 6AF2 make the SDK ask for the code | `common/apdu/StatusWord.kt:57`, `operations/Command.kt:106` |
| 6A86 to READ (of the card) means the access code | `operations/read/ReadCommand.kt:52` |
| 6A86 to a command with the passcode means the passcode, unless the card says none is set and none was typed | `operations/Command.kt:108` |
| 6A88 to a derivation: no key at that path | the author (measured) |
| 9001 to 9007 (codes changed) are not taken for success: nothing here changes codes | our choice |

## Fields (`tlv.rs`)

| Fact | Source |
|---|---|
| Tag of one byte; length of one, or `FF` and two | `common/tlv/Tlv.kt:46` |
| `FF` form from 255 on | `common/tlv/Tlv.kt:104` |
| The first of several fields with one tag counts | `common/tlv/TlvDecoder.kt:54` |
| A reply without fields is an error | `common/apdu/ResponseApdu.kt:31`, `operations/Command.kt:249` |
| Numbers are of 1, 2 or 4 bytes, big-endian | `common/extensions/ByteArray.kt:19` |
| A yes/no field says yes by being there | `common/tlv/TlvDecoder.kt:98`, `common/tlv/TlvDecoder.kt:55` |
| Text is UTF-8, may end in a zero byte | `common/extensions/ByteArray.kt:16` |
| 01 card id | `common/tlv/TlvTag.kt:32` |
| 02 status | `common/tlv/TlvTag.kt:33` |
| 05 curve | `common/tlv/TlvTag.kt:36` |
| 07 signing method | `common/tlv/TlvTag.kt:38` |
| 09 security delay (its name there: PauseBeforePin2) | `common/tlv/TlvTag.kt:40` |
| 0A settings | `common/tlv/TlvTag.kt:41` |
| 0B UID | `common/tlv/TlvTag.kt:65` |
| 0C card data, fields of its own | `common/tlv/TlvTag.kt:43`, `common/deserialization/CardDeserializer.kt:163` |
| 10 access code | `common/tlv/TlvTag.kt:48` |
| 11 passcode | `common/tlv/TlvTag.kt:49` |
| 1A, 1B session keys A and B | `common/tlv/TlvTag.kt:59`, `common/tlv/TlvTag.kt:60` |
| 1C pause | `common/tlv/TlvTag.kt:61` |
| 23 mode | `common/tlv/TlvTag.kt:78` |
| 3A there if not activated | `common/tlv/TlvTag.kt:81`, `common/deserialization/CardDeserializer.kt:177` |
| 50, 51 hashes and their size | `common/tlv/TlvTag.kt:89`, `common/tlv/TlvTag.kt:90` |
| 59 passcode is the default, 5A access code is | `common/tlv/TlvTag.kt:94`, `common/tlv/TlvTag.kt:93` |
| 60 key, 61 signatures | `common/tlv/TlvTag.kt:96`, `common/tlv/TlvTag.kt:97` |
| 65 wallet's place, 66 room for wallets, 68 a wallet | `common/tlv/TlvTag.kt:101`, `common/tlv/TlvTag.kt:102`, `common/tlv/TlvTag.kt:104` |
| 6A path, 6B chain code | `common/tlv/TlvTag.kt:106`, `common/tlv/TlvTag.kt:107` |
| 80 firmware, 83 issuer's name | `common/tlv/TlvTag.kt:110`, `common/tlv/TlvTag.kt:113` |
| D0, D1 backup status and count | `common/tlv/TlvTag.kt:148`, `common/tlv/TlvTag.kt:149` |
| Place and room are one byte (when sent) | `common/tlv/TlvTag.kt:182` |

## Codes (`session.rs`)

| Fact | Source |
|---|---|
| The default access code is `000000`, the default passcode `000` | `common/UserCode.kt:20`, `common/UserCode.kt:21` |
| A code is sent as SHA-256 of its UTF-8 text | `common/UserCode.kt:17`, `common/extensions/String.kt:9` |
| Every command carries the access code, the default one if none is set | `common/core/SessionEnvironment.kt:33`, `operations/read/ReadCommand.kt:67` |
| SIGN carries the passcode too, right after it | `operations/sign/SignCommand.kt:186`, `common/core/SessionEnvironment.kt:34` |
| Whether an access code is set: told from firmware 4.33 on | `common/card/FirmwareVersion.kt:107`, `common/deserialization/CardDeserializer.kt:123` |
| Whether a passcode is set: told from 4.1 on | `common/card/FirmwareVersion.kt:97`, `common/deserialization/CardDeserializer.kt:130` |
| A new code needs a new session key | `common/core/CardSession.kt:592` |
| READ of the card answers whatever the access code | the author (measured) |
| An owner's code only inside strong encryption, never one known to be wrong | the author |

## Encryption (`session.rs`, `crypto.rs`)

| Fact | Source |
|---|---|
| None, fast, strong are 0, 1, 2 | `common/card/EncryptionMode.kt:7` |
| Strong is the strongest, and every card has it | `common/card/Card.kt:383` |
| 6982: none, then fast, then strong, then an error | `operations/Command.kt:165` |
| OPEN SESSION: key A (1A), P1 0, P2 the encryption, sent in the clear | `operations/OpenSessionCommand.kt:30`, `operations/OpenSessionCommand.kt:33`, `common/core/CardSession.kt:439` |
| It answers key B and the UID | `operations/OpenSessionCommand.kt:40` |
| Fast: key A is 16 random bytes, the secret is A and B | `crypto/EncryptionHelper.kt:56`, `crypto/EncryptionHelper.kt:59` |
| Strong: ECDH on secp256k1, key A uncompressed | `crypto/EncryptionHelper.kt:39`, `crypto/EncryptionHelper.kt:51`, `crypto/EncryptionHelper.kt:32` |
| The ECDH secret is the shared point's x, 32 bytes | SEC 1, 3.3.1 |
| Access code's hash through PBKDF2, salt the UID, 50 rounds | `common/core/CardSession.kt:448` |
| PBKDF2 is with HMAC-SHA-256, 32 bytes out | `crypto/Pbkdf2.kt:15`, `crypto/Pbkdf2.kt:22`; RFC 8018 |
| Session key: SHA-256 of the secret and that | `common/core/CardSession.kt:456` |
| Command: P1 the encryption, P2 as it was | `common/apdu/CommandApdu.kt:74` |
| Encrypted: length (two bytes), CRC, fields | `common/apdu/CommandApdu.kt:69` |
| AES-CBC, PKCS #7, zero IV | `crypto/CryptoUtils.kt:190`, `crypto/CryptoUtils.kt:232` |
| CRC: starts at 6363, low byte first (CRC_A of ISO 14443-3) | `common/extensions/ByteArray.kt:76` |
| Replies the same; bytes after the length are let pass | `common/apdu/ResponseApdu.kt:47`, `common/apdu/ResponseApdu.kt:53` |
| A reply shorter than a block is not encrypted | `common/apdu/ResponseApdu.kt:43` |

## Security delays (`session.rs`)

| Fact | Source |
|---|---|
| At 9789 the same command is sent again, at once, until it is done | `operations/Command.kt:153`, `operations/Command.kt:163` |
| The reply says in 1C what is left; it may not | `operations/Command.kt:227` |
| Its unit is a hundredth of a second (shown divided by 100, though named `ms`) | `android/ui/widget/progressBar/ProgressbarStateWidget.kt:137` |
| Field 09 is in hundredths of a second as well | `common/deserialization/CardDeserializer.kt:187`, `operations/personalization/PersonalizeCommand.kt:109` |

## The card (`data.rs`)

| Fact | Source |
|---|---|
| READ with mode 1 reads the card: code, mode | `operations/read/ReadCommand.kt:67`, `operations/read/ReadCommand.kt:68`, `operations/read/ReadMode.kt:10` |
| Status 0 not personalized, 1 empty, 2 loaded, 3 purged | `common/card/Card.kt:180` |
| 0 and 3 are refused, and a card not activated | `common/deserialization/CardDeserializer.kt:170`, `common/deserialization/CardDeserializer.kt:177` |
| Room for one wallet if it does not say | `common/deserialization/CardDeserializer.kt:188` |
| No delay if it does not say | `common/deserialization/CardDeserializer.kt:187` |
| The issuer's name is in the card data | `common/deserialization/CardDeserializer.kt:145` |
| Firmware "6.33r", "4.39d SDK": numbers, then letters | `common/card/FirmwareVersion.kt:33`, `common/card/FirmwareVersion.kt:136` |
| Compared by major, minor, patch | `common/card/FirmwareVersion.kt:57` |
| Several wallets from 4.0 on | `common/card/FirmwareVersion.kt:87` |
| Derivation from 4.39 on | `common/card/FirmwareVersion.kt:117`, `operations/sign/SignCommand.kt:84` |
| Newer firmware is taken like the newest known | the author |
| Settings bits 10, 20 (codes can be changed), 80 (no default access code) | `common/card/Card.kt:402`, `common/card/Card.kt:403`, `common/card/Card.kt:405`, `common/card/Card.kt:356` |
| 1000 unencrypted, 2000 fast encryption | `common/card/Card.kt:410`, `common/card/Card.kt:411` |
| 200000 derives, 400000 backup, 800000 import, 4000000 no files | `common/card/Card.kt:422`, `common/card/Card.kt:423`, `common/card/Card.kt:424`, `common/card/Card.kt:421` |
| Without the bit for deriving, no paths | `operations/read/ReadWalletCommand.kt:49`, `operations/sign/SignCommand.kt:90` |
| Signing method: a number, or with bit 80 a bit for each; signing a hash is number 0 | `common/card/SigningMethod.kt:14`, `common/card/SigningMethod.kt:23` |
| If it names methods and that is not one, it signs no hashes | `operations/sign/SignCommand.kt:99` |
| Backup status 0 none, 1 linked, 2 active; the count is of cards | `common/card/Card.kt:237`, `common/card/Card.kt:220` |

## Wallets (`data.rs`, `session.rs`)

| Fact | Source |
|---|---|
| READ with mode 3 lists them: code, card id, mode, place to go on from | `operations/read/ReadWalletsListCommand.kt:74`, `operations/read/ReadWalletsListCommand.kt:76`, `operations/read/ReadWalletsListCommand.kt:77`, `operations/read/ReadMode.kt:12` |
| The list goes on until as many places were given as there is room, empty ones counted | `operations/read/ReadWalletsListCommand.kt:58`, `operations/read/ReadWalletsListCommand.kt:89`, `common/deserialization/WalletDeserializer.kt:33` |
| A part without any wallet field is an error | `common/deserialization/WalletDeserializer.kt:20` |
| Status 02 loaded, 82 backed up, 42 imported, C2 both; all others hold no wallet | `common/card/CardWallet.kt:83`, `common/card/CardWallet.kt:98`, `common/card/CardWallet.kt:108`, `common/card/CardWallet.kt:113`, `common/card/CardWallet.kt:128` |
| A status not known counts as no wallet | `common/deserialization/WalletDeserializer.kt:38` |
| Key, curve and place must be there; the chain code may be | `common/deserialization/WalletDeserializer.kt:57`, `common/deserialization/WalletDeserializer.kt:58`, `common/deserialization/WalletDeserializer.kt:59`, `common/deserialization/WalletDeserializer.kt:63` |
| Curves by name, `secp256k1` ours | `common/card/EllipticCurve.kt:7` |
| Its key may be compressed or not | `common/card/CardWallet.kt:14` |
| Key and chain code are the BIP32 master key | `common/card/CardWallet.kt:20`, `common/card/CardWallet.kt:69` |
| Replies name the card | `operations/read/ReadWalletsListCommand.kt:91`, `operations/read/ReadWalletCommand.kt:84`, `operations/sign/SignCommand.kt:224` |

## Derivation (`session.rs`)

| Fact | Source |
|---|---|
| READ with mode 2: code, card id, mode, place, path | `operations/read/ReadWalletCommand.kt:63`, `operations/read/ReadWalletCommand.kt:67`, `operations/read/ReadMode.kt:11` |
| It answers a wallet with the derived key and chain code | `operations/derivation/DeriveWalletPublicKeyTask.kt:43` |
| A path is four bytes a step, big-endian, hardened ones from 2^31 | `common/tlv/TlvEncoder.kt:146`, `crypto/hdWallet/DerivationNode.kt:39`, `crypto/hdWallet/DerivationNode.kt:13` |
| Five steps work, six do not | the author (measured) |
| Fingerprints, extended keys, derivation of public keys | BIP32 |

## Signing (`session.rs`)

| Fact | Source |
|---|---|
| Fields: access code, passcode, card id, size, hashes, place, path | `operations/sign/SignCommand.kt:185`, `operations/sign/SignCommand.kt:188`, `operations/sign/SignCommand.kt:189`, `operations/sign/SignCommand.kt:192`, `operations/sign/SignCommand.kt:199` |
| The size is one byte up to 255 | `operations/sign/SignCommand.kt:181` |
| Hashes one after the other, at most 10 of 32 bytes | `operations/sign/ChunkHashesUtils.kt:8`, `operations/sign/ChunkHashesUtils.kt:24` |
| One key to a command | `operations/sign/SignCommand.kt:70` |
| Signatures one after the other, in the hashes' order | `operations/sign/SignCommand.kt:240` |
| 64 bytes each, r and s | `crypto/Secp256k1.kt:105`, `crypto/Secp256k1.kt:54` |
| S as the card gives it may be high | `operations/sign/SignCommand.kt:237`, `crypto/Secp256k1.kt:104` |
| No terminal key from 4.39 on, so none is sent | `operations/sign/SignCommand.kt:254` |
| Low S | BIP 62, BIP 146 |

## Test vectors

| What | Source |
|---|---|
| READ with the default access code | `test/common/apdu/CommandApduTest.kt:22` |
| CRC_A | ISO 14443-3, annex B |
| AES-256-CBC | NIST SP 800-38A, F.2.5 |
| PBKDF2 with HMAC-SHA-256 | RFC 7914, section 11 |
| secp256k1's generator | SEC 2 |

What the mock card only assumes is in the header of `mock.rs`.
