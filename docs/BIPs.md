# Gallium — BIPs

**Rule for this file: every Bitcoin Improvement Proposal, what it is in a
few words, its status, and whether Gallium supports it. The last column
states only what is found in the source code; no intentions.** What the
features do is in `FEATURES.md`, departures from a BIP in `BITCOIN.md`.

Numbers and status are from [bitcoin.org/bips](https://bitcoin.org/bips/),
compared with its source, the
[BIPs repository](https://github.com/bitcoin/bips) (at 79c931e,
2026-12-23), both read on 2026-12-25. Support was checked in the code of
1.0.7.

Status: **Draft** still being worked on; **Complete** finished by its
authors and recommended for adoption; **Deployed** in use; **Closed**
withdrawn, rejected or replaced.

- ¹ The repository has a newer status, given in brackets.
- ² Not listed on bitcoin.org yet; the status is the repository's.

Gallium: **Yes**; **Partly**, with what is covered; **No**, something a
wallet could do and Gallium does not; **—**, nothing for a wallet to
support: rules and messages of nodes and miners (Gallium talks to Electrum
servers, not to nodes), changes to Bitcoin's rules that are not active,
or the BIP process itself.

| BIP | Title | What it is | Status | Gallium |
|---|---|---|---|---|
| [1](https://github.com/bitcoin/bips/blob/master/bip-0001.mediawiki) | BIP Purpose and Guidelines | First rules for writing and handling BIPs | Closed | — |
| [2](https://github.com/bitcoin/bips/blob/master/bip-0002.mediawiki) | BIP process, revised | Second version of the BIP process | Closed | — |
| [3](https://github.com/bitcoin/bips/blob/master/bip-0003.md) | Updated BIP Process | The BIP process in use today | Deployed | — |
| [8](https://github.com/bitcoin/bips/blob/master/bip-0008.mediawiki) | Version bits with lock-in by height | Soft-fork activation by miner signalling, with deadlines in block heights | Complete | — |
| [9](https://github.com/bitcoin/bips/blob/master/bip-0009.mediawiki) | Version bits with timeout and delay | Soft-fork activation by miner signalling, with deadlines in time | Deployed | — |
| [10](https://github.com/bitcoin/bips/blob/master/bip-0010.mediawiki) | Multi-Sig Transaction Distribution | Text format to pass a multisig transaction between signers | Closed | No |
| [11](https://github.com/bitcoin/bips/blob/master/bip-0011.mediawiki) | M-of-N Standard Transactions | Bare multisig outputs (m of n keys in the script itself) | Deployed | No: its multisig is always behind a script hash |
| [12](https://github.com/bitcoin/bips/blob/master/bip-0012.mediawiki) | OP_EVAL | Opcode that runs a script taken from the stack; BIP16 was chosen instead | Closed | — |
| [13](https://github.com/bitcoin/bips/blob/master/bip-0013.mediawiki) | Address Format for pay-to-script-hash | Addresses for script hashes (`3…`) | Deployed | **Yes** |
| [14](https://github.com/bitcoin/bips/blob/master/bip-0014.mediawiki) | Protocol Version and User Agent | Separates protocol version from the client's name on the network | Deployed | — |
| [15](https://github.com/bitcoin/bips/blob/master/bip-0015.mediawiki) | Aliases | Names in place of addresses, looked up on a server | Closed | No |
| [16](https://github.com/bitcoin/bips/blob/master/bip-0016.mediawiki) | Pay to Script Hash | Pay to a script's hash (P2SH) | Deployed | **Yes**, for nested SegWit and nested multisig; no legacy P2SH multisig |
| [17](https://github.com/bitcoin/bips/blob/master/bip-0017.mediawiki) | OP_CHECKHASHVERIFY (CHV) | Opcode to check a script's hash; BIP16 was chosen instead | Closed | — |
| [18](https://github.com/bitcoin/bips/blob/master/bip-0018.mediawiki) | hashScriptCheck | Another way to check hashed scripts, alternative to BIP16 | Complete | — |
| [19](https://github.com/bitcoin/bips/blob/master/bip-0019.mediawiki) | M-of-N Standard Transactions (Low SigOp) | Bare multisig that counts fewer signature operations | Closed | No |
| [20](https://github.com/bitcoin/bips/blob/master/bip-0020.mediawiki) | URI Scheme | First `bitcoin:` payment links; replaced by BIP21 | Closed | No |
| [21](https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki) | URI Scheme | `bitcoin:` payment links with amount, label and message | Closed | **Yes**, pasted into Send; Receive shows the plain address |
| [22](https://github.com/bitcoin/bips/blob/master/bip-0022.mediawiki) | getblocktemplate - Fundamentals | How mining software gets a block to work on from a node | Deployed | — |
| [23](https://github.com/bitcoin/bips/blob/master/bip-0023.mediawiki) | getblocktemplate - Pooled Mining | Additions to BIP22 for mining pools | Deployed | — |
| [30](https://github.com/bitcoin/bips/blob/master/bip-0030.mediawiki) | Duplicate transactions | Forbids a transaction with the same id as an unspent older one | Deployed | — |
| [31](https://github.com/bitcoin/bips/blob/master/bip-0031.mediawiki) | Pong message | Reply to a ping between nodes | Deployed | — |
| [32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) | Hierarchical Deterministic Wallets | All keys of a wallet derived from one seed | Deployed | **Yes** |
| [33](https://github.com/bitcoin/bips/blob/master/bip-0033.mediawiki) | Stratized Nodes | Splits nodes into servers and light clients | Closed | — |
| [34](https://github.com/bitcoin/bips/blob/master/bip-0034.mediawiki) | Block v2, Height in Coinbase | Block height in the coinbase transaction | Deployed | — |
| [35](https://github.com/bitcoin/bips/blob/master/bip-0035.mediawiki) | mempool message | Asks a node for the list of its unconfirmed transactions | Deployed | — |
| [36](https://github.com/bitcoin/bips/blob/master/bip-0036.mediawiki) | Custom Services | Lets nodes announce services of their own | Closed | — |
| [37](https://github.com/bitcoin/bips/blob/master/bip-0037.mediawiki) | Connection Bloom filtering | Light clients get only matching transactions, by a Bloom filter | Deployed | No: uses Electrum servers |
| [38](https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki) | Passphrase-protected private key | Private key encrypted with a passphrase (`6P…`) | Deployed | No |
| [39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) | Mnemonic code for generating deterministic keys | Seed as 12 to 24 words | Deployed | **Yes**, English words, with optional passphrase |
| [42](https://github.com/bitcoin/bips/blob/master/bip-0042.mediawiki) | A finite monetary supply for Bitcoin | Makes sure the block reward ends and never comes back | Deployed | — |
| [43](https://github.com/bitcoin/bips/blob/master/bip-0043.mediawiki) | Purpose Field for Deterministic Wallets | First step of a derivation path names its purpose | Deployed | **Yes** |
| [44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) | Multi-Account Hierarchy for Deterministic Wallets | Account paths for legacy addresses (`m/44'`) | Deployed | **Yes** |
| [45](https://github.com/bitcoin/bips/blob/master/bip-0045.mediawiki) | Structure for Deterministic P2SH Multisignature Wallets | Paths for legacy P2SH multisig (`m/45'`) | Complete | No |
| [46](https://github.com/bitcoin/bips/blob/master/bip-0046.mediawiki) | Address Scheme for Timelocked Fidelity Bonds | Addresses for coins locked until a date, as fidelity bonds | Draft | No |
| [47](https://github.com/bitcoin/bips/blob/master/bip-0047.mediawiki) | Reusable Payment Codes for Hierarchical Deterministic Wallets | Reusable payment codes: a new address for each payment (PayNym) | Deployed | No |
| [48](https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki) | Multi-Script Hierarchy for Multi-Sig Wallets | Account paths for multisig keys (`m/48'`) | Deployed | **Yes**, native and nested SegWit |
| [49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki) | Derivation scheme for P2WPKH-nested-in-P2SH based accounts | Account paths for nested SegWit addresses (`m/49'`) | Deployed | **Yes** |
| [50](https://github.com/bitcoin/bips/blob/master/bip-0050.mediawiki) | March 2013 Chain Fork Post-Mortem | What happened in the chain split of March 2013 | Deployed | — |
| [52](https://github.com/bitcoin/bips/blob/master/bip-0052.mediawiki) | Durable, Low Energy Bitcoin PoW | Proof of work that needs less energy (optical) | Closed | — |
| [53](https://github.com/bitcoin/bips/blob/master/bip-0053.mediawiki) | Disallow 64-byte transactions | Forbids transactions of 64 bytes, which can be mistaken for part of the Merkle tree | Draft | — (its own SPV check already refuses them) |
| [54](https://github.com/bitcoin/bips/blob/master/bip-0054.md) | Consensus Cleanup | Soft fork that fixes old flaws: timewarp, slow blocks, 64-byte transactions | Complete | — |
| [60](https://github.com/bitcoin/bips/blob/master/bip-0060.mediawiki) | Fixed Length "version" Message (Relay-Transactions Field) | Fixed length for a node's first message | Closed | — |
| [61](https://github.com/bitcoin/bips/blob/master/bip-0061.mediawiki) | Reject P2P message | Message telling a node why its data was rejected | Deployed | — |
| [62](https://github.com/bitcoin/bips/blob/master/bip-0062.mediawiki) | Dealing with malleability | Rules against changing a transaction's id without its owner | Closed | — |
| [64](https://github.com/bitcoin/bips/blob/master/bip-0064.mediawiki) | getutxo message | Asks a node for unspent outputs | Closed | — |
| [65](https://github.com/bitcoin/bips/blob/master/bip-0065.mediawiki) | OP_CHECKLOCKTIMEVERIFY | Opcode that locks coins until a height or time | Deployed | No: makes no time-locked scripts |
| [66](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki) | Strict DER signatures | Only one valid encoding (strict DER) for signatures | Deployed | **Yes** |
| [67](https://github.com/bitcoin/bips/blob/master/bip-0067.mediawiki) | Deterministic Pay-to-script-hash multi-signature addresses through public key sorting | Sorts the keys of a multisig, so their order does not matter | Complete | **Yes**, for its SegWit multisig |
| [68](https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki) | Relative lock-time using consensus-enforced sequence numbers | Lock time of an input relative to when its coin was confirmed | Deployed | No: makes no relative locks |
| [69](https://github.com/bitcoin/bips/blob/master/bip-0069.mediawiki) | Lexicographical Indexing of Transaction Inputs and Outputs | Fixed order of inputs and outputs in a transaction | Complete | No: puts them in random order |
| [70](https://github.com/bitcoin/bips/blob/master/bip-0070.mediawiki) | Payment Protocol | Payment requests signed by the merchant, fetched from a server | Deployed | No |
| [71](https://github.com/bitcoin/bips/blob/master/bip-0071.mediawiki) | Payment Protocol MIME types | File types for BIP70 messages | Deployed | No |
| [72](https://github.com/bitcoin/bips/blob/master/bip-0072.mediawiki) | bitcoin: uri extensions for Payment Protocol | Payment links that point to a BIP70 request | Deployed | No |
| [73](https://github.com/bitcoin/bips/blob/master/bip-0073.mediawiki) | Use "Accept" header for response type negotiation with Payment Request URLs | Lets a server send either a web page or a payment request | Deployed | No |
| [74](https://github.com/bitcoin/bips/blob/master/bip-0074.mediawiki) | Allow zero value OP_RETURN in Payment Protocol | Zero-value data outputs in BIP70 requests | Closed | No |
| [75](https://github.com/bitcoin/bips/blob/master/bip-0075.mediawiki) | Out of Band Address Exchange using Payment Protocol Encryption | Encrypted exchange of BIP70 payment details | Deployed | No |
| [77](https://github.com/bitcoin/bips/blob/master/bip-0077.md) | Async Payjoin | Payjoin without both sides being online at once | Draft | No |
| [78](https://github.com/bitcoin/bips/blob/master/bip-0078.mediawiki) | A Simple Payjoin Proposal | Payjoin: the receiver adds inputs too, for privacy | Deployed | No |
| [79](https://github.com/bitcoin/bips/blob/master/bip-0079.mediawiki) | Bustapay :: a practical coinjoin protocol | Bustapay, an earlier form of payjoin | Closed | No |
| [80](https://github.com/bitcoin/bips/blob/master/bip-0080.mediawiki) | Hierarchy for Non-Colored Voting Pool Deterministic Multisig Wallets | Key paths for multisig voting pools | Closed | No |
| [81](https://github.com/bitcoin/bips/blob/master/bip-0081.mediawiki) | Hierarchy for Colored Voting Pool Deterministic Multisig Wallets | Key paths for voting pools with colored coins | Closed | No |
| [83](https://github.com/bitcoin/bips/blob/master/bip-0083.mediawiki) | Dynamic Hierarchical Deterministic Key Trees | Key trees that branch as needed | Closed | No |
| [84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) | Derivation scheme for P2WPKH based accounts | Account paths for native SegWit addresses (`m/84'`) | Deployed | **Yes** |
| [85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) | Deterministic Entropy From BIP32 Keychains | Derives further seeds from one seed | Deployed | No |
| [86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) | Key Derivation for Single Key P2TR Outputs | Account paths for single-key Taproot addresses (`m/86'`) | Deployed | **Yes** |
| [87](https://github.com/bitcoin/bips/blob/master/bip-0087.mediawiki) | Hierarchy for Deterministic Multisig Wallets | Account paths for multisig, any script type (`m/87'`) | Complete | **Partly**: Tangem's multisig keys, others are at BIP48; see B18 in `BITCOIN.md` |
| [88](https://github.com/bitcoin/bips/blob/master/bip-0088.mediawiki) | Hierarchical Deterministic Path Templates | Templates that say which derivation paths are allowed | Complete | No |
| [89](https://github.com/bitcoin/bips/blob/master/bip-0089.mediawiki) | Chain Code Delegation | A cosigner signs without being able to see the whole wallet | Deployed | No |
| [90](https://github.com/bitcoin/bips/blob/master/bip-0090.mediawiki) | Buried Deployments | Treats old soft forks as active from a fixed height | Deployed | — |
| [91](https://github.com/bitcoin/bips/blob/master/bip-0091.mediawiki) | Reduced threshold Segwit MASF | Lower threshold for activating SegWit | Deployed | — |
| [93](https://github.com/bitcoin/bips/blob/master/bip-0093.mediawiki) | codex32: Checksummed SSSS-aware BIP32 seeds | Seed backup by hand in checksummed codes, whole or in shares (codex32) | Draft | No: shares are SLIP-39 |
| [94](https://github.com/bitcoin/bips/blob/master/bip-0094.mediawiki) | Testnet 4 | The test network Testnet4 | Deployed | **Yes** |
| [95](https://github.com/bitcoin/bips/blob/master/bip-0095.md) | Testnet 5 | The test network Testnet 5, meant to replace Testnet4 | Draft ¹ (now Deployed) | No |
| [98](https://github.com/bitcoin/bips/blob/master/bip-0098.mediawiki) | Fast Merkle Trees | A faster kind of Merkle tree | Draft | — |
| [99](https://github.com/bitcoin/bips/blob/master/bip-0099.mediawiki) | Motivation and deployment of consensus rule changes ([soft/hard]forks) | Kinds of rule changes and how to deploy them | Closed | — |
| [100](https://github.com/bitcoin/bips/blob/master/bip-0100.mediawiki) | Dynamic maximum block size by miner vote | Block size limit set by miners' votes | Closed | — |
| [101](https://github.com/bitcoin/bips/blob/master/bip-0101.mediawiki) | Increase maximum block size | Block size limit of 8 MB, doubling every two years | Closed | — |
| [102](https://github.com/bitcoin/bips/blob/master/bip-0102.mediawiki) | Block size increase to 2MB | One-time block size increase to 2 MB | Closed | — |
| [103](https://github.com/bitcoin/bips/blob/master/bip-0103.mediawiki) | Block size following technological growth | Block size limit growing 17.7% a year | Closed | — |
| [104](https://github.com/bitcoin/bips/blob/master/bip-0104.mediawiki) | 'Block75' - Max block size like difficulty | Block size limit adjusted like difficulty, for 75% full blocks | Closed | — |
| [105](https://github.com/bitcoin/bips/blob/master/bip-0105.mediawiki) | Consensus based block size retargeting algorithm | Miners vote for block size by mining at higher difficulty | Closed | — |
| [106](https://github.com/bitcoin/bips/blob/master/bip-0106.mediawiki) | Dynamically Controlled Bitcoin Block Size Max Cap | Block size limit that follows how full blocks are | Closed | — |
| [107](https://github.com/bitcoin/bips/blob/master/bip-0107.mediawiki) | Dynamic limit on the block size | Block size limit raised in steps, then by use | Closed | — |
| [109](https://github.com/bitcoin/bips/blob/master/bip-0109.mediawiki) | Two million byte size limit with sigop and sighash limits | Blocks of 2 MB, with limits on signature checks | Closed | — |
| [110](https://github.com/bitcoin/bips/blob/master/bip-0110.mediawiki) | Reduced Data Temporary Softfork | Temporary limits on data stored in transactions | Closed | — |
| [111](https://github.com/bitcoin/bips/blob/master/bip-0111.mediawiki) | NODE_BLOOM service bit | How a node says whether it offers Bloom filters | Deployed | — |
| [112](https://github.com/bitcoin/bips/blob/master/bip-0112.mediawiki) | CHECKSEQUENCEVERIFY | Opcode for locks relative to a coin's confirmation | Deployed | No: makes no time-locked scripts |
| [113](https://github.com/bitcoin/bips/blob/master/bip-0113.mediawiki) | Median time-past as endpoint for lock-time calculations | Lock times measured by the median time of past blocks | Deployed | — |
| [114](https://github.com/bitcoin/bips/blob/master/bip-0114.mediawiki) | Merkelized Abstract Syntax Tree | Scripts as a tree, revealing only the branch used | Closed | — |
| [115](https://github.com/bitcoin/bips/blob/master/bip-0115.mediawiki) | Generic anti-replay protection using Script | Opcode that makes a transaction valid on one chain only | Closed | — |
| [116](https://github.com/bitcoin/bips/blob/master/bip-0116.mediawiki) | MERKLEBRANCHVERIFY | Opcode to prove that something is in a Merkle tree | Draft | — |
| [117](https://github.com/bitcoin/bips/blob/master/bip-0117.mediawiki) | Tail Call Execution Semantics | Lets a script run another one left on the stack | Draft | — |
| [118](https://github.com/bitcoin/bips/blob/master/bip-0118.mediawiki) | SIGHASH_ANYPREVOUT for Taproot Scripts | Signatures that do not commit to one particular coin | Draft | — |
| [119](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki) | CHECKTEMPLATEVERIFY | Opcode that fixes in advance how a coin can be spent (CTV) | Draft | — |
| [120](https://github.com/bitcoin/bips/blob/master/bip-0120.mediawiki) | Proof of Payment | Proves to someone that you made a payment | Closed | No |
| [121](https://github.com/bitcoin/bips/blob/master/bip-0121.mediawiki) | Proof of Payment URI scheme | Links that ask for a BIP120 proof | Closed | No |
| [122](https://github.com/bitcoin/bips/blob/master/bip-0122.mediawiki) | URI scheme for Blockchain references / exploration | Links to blocks, transactions and addresses | Draft | No |
| [123](https://github.com/bitcoin/bips/blob/master/bip-0123.mediawiki) | BIP Classification | Sorts BIPs into layers | Deployed | — |
| [124](https://github.com/bitcoin/bips/blob/master/bip-0124.mediawiki) | Hierarchical Deterministic Script Templates | Notation for script templates with derived keys | Closed | No |
| [125](https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki) | Opt-in Full Replace-by-Fee Signaling | Marks a payment as replaceable by one with a higher fee | Deployed | **Yes** |
| [126](https://github.com/bitcoin/bips/blob/master/bip-0126.mediawiki) | Best Practices for Heterogeneous Input Script Transactions | Privacy advice for spending coins of several addresses together | Draft | No |
| [127](https://github.com/bitcoin/bips/blob/master/bip-0127.mediawiki) | Simple Proof-of-Reserves Transactions | Proves control of coins without spending them | Complete | No |
| [128](https://github.com/bitcoin/bips/blob/master/bip-0128.mediawiki) | Timelock-Recovery Storage Format | File format for a time-locked recovery plan | Draft | No |
| [129](https://github.com/bitcoin/bips/blob/master/bip-0129.mediawiki) | Bitcoin Secure Multisig Setup (BSMS) | Setting up a multisig between wallets safely (BSMS) | Complete | **Partly**: imports the finished, unencrypted record; no key exchange or export |
| [130](https://github.com/bitcoin/bips/blob/master/bip-0130.mediawiki) | sendheaders message | Announces new blocks by their headers | Deployed | — |
| [131](https://github.com/bitcoin/bips/blob/master/bip-0131.mediawiki) | "Coalescing Transaction" Specification (wildcard inputs) | One input that spends all coins of an address | Closed | — |
| [132](https://github.com/bitcoin/bips/blob/master/bip-0132.mediawiki) | Committee-based BIP Acceptance Process | A committee to accept BIPs | Closed | — |
| [133](https://github.com/bitcoin/bips/blob/master/bip-0133.mediawiki) | feefilter message | Tells other nodes the lowest fee rate of interest | Deployed | — |
| [134](https://github.com/bitcoin/bips/blob/master/bip-0134.mediawiki) | Flexible Transactions | New transaction format with named fields | Closed | — |
| [135](https://github.com/bitcoin/bips/blob/master/bip-0135.mediawiki) | Generalized version bits voting | Miner signalling with its own threshold for each change | Closed | — |
| [136](https://github.com/bitcoin/bips/blob/master/bip-0136.mediawiki) | Bech32 Encoded Tx Position References | Short text reference to a confirmed transaction | Draft | No |
| [137](https://github.com/bitcoin/bips/blob/master/bip-0137.mediawiki) | Signatures of Messages using Private Keys | Signed messages for legacy and SegWit addresses | Deployed | **Yes**, sign and verify |
| [138](https://github.com/bitcoin/bips/blob/master/bip-0138.md) | Compact Encryption Scheme for Non-seed Wallet Data | Encrypts descriptors and wallet data to the wallet's own keys | Draft ² | No |
| [139](https://github.com/bitcoin/bips/blob/master/bip-0139.md) | Wallet Metadata Export Format | Common file format for a wallet's accounts, labels and transactions | Draft ² | No |
| [140](https://github.com/bitcoin/bips/blob/master/bip-0140.mediawiki) | Normalized TXID | Transaction id that leaves out the signatures | Closed | — |
| [141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki) | Segregated Witness (Consensus layer) | Segregated Witness: signatures apart from the transaction | Deployed | **Yes** |
| [142](https://github.com/bitcoin/bips/blob/master/bip-0142.mediawiki) | Address Format for Segregated Witness | First SegWit address format; replaced by BIP173 | Closed | No |
| [143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki) | Transaction Signature Verification for Version 0 Witness Program | What a SegWit v0 signature signs, the amount included | Deployed | **Yes** |
| [144](https://github.com/bitcoin/bips/blob/master/bip-0144.mediawiki) | Segregated Witness (Peer Services) | How nodes send SegWit blocks and transactions | Deployed | — |
| [145](https://github.com/bitcoin/bips/blob/master/bip-0145.mediawiki) | getblocktemplate Updates for Segregated Witness | BIP22 with SegWit | Deployed | — |
| [146](https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki) | Dealing with signature encoding malleability | Only low-S signatures, and empty ones where a check fails | Closed | — |
| [147](https://github.com/bitcoin/bips/blob/master/bip-0147.mediawiki) | Dealing with dummy stack element malleability | The unused element in a multisig must be empty | Deployed | **Yes** |
| [148](https://github.com/bitcoin/bips/blob/master/bip-0148.mediawiki) | Mandatory activation of segwit deployment | Users' nodes insist on SegWit's activation (UASF) | Deployed | — |
| [149](https://github.com/bitcoin/bips/blob/master/bip-0149.mediawiki) | Segregated Witness (second deployment) | A second try to activate SegWit, had the first failed | Closed | — |
| [150](https://github.com/bitcoin/bips/blob/master/bip-0150.mediawiki) | Peer Authentication | Nodes prove their identity to each other | Closed | — |
| [151](https://github.com/bitcoin/bips/blob/master/bip-0151.mediawiki) | Peer-to-Peer Communication Encryption | First plan for encrypted links between nodes; see BIP324 | Closed | — |
| [152](https://github.com/bitcoin/bips/blob/master/bip-0152.mediawiki) | Compact Block Relay | Sends blocks as short lists of known transactions | Deployed | — |
| [154](https://github.com/bitcoin/bips/blob/master/bip-0154.mediawiki) | Rate Limiting via peer specified challenges | Nodes ask for work before accepting a connection | Closed | — |
| [155](https://github.com/bitcoin/bips/blob/master/bip-0155.mediawiki) | addrv2 message | Node addresses for newer networks such as Tor v3 and I2P | Deployed | — |
| [156](https://github.com/bitcoin/bips/blob/master/bip-0156.mediawiki) | Dandelion - Privacy Enhancing Routing | Hides which node a transaction comes from | Closed | — |
| [157](https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki) | Client Side Block Filtering | How light clients fetch block filters from nodes | Deployed | No: uses Electrum servers |
| [158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki) | Compact Block Filters for Light Clients | Compact block filters: which blocks concern a wallet | Deployed | No: uses Electrum servers |
| [159](https://github.com/bitcoin/bips/blob/master/bip-0159.mediawiki) | NODE_NETWORK_LIMITED service bit | How a node says it keeps only recent blocks | Deployed | — |
| [171](https://github.com/bitcoin/bips/blob/master/bip-0171.mediawiki) | Currency/exchange rate information API | Common interface for exchange rates | Closed | No |
| [172](https://github.com/bitcoin/bips/blob/master/bip-0172.mediawiki) | Define Bitcoin Subunits as Satoshis | Names the smallest unit satoshi, or sats | Draft | **Partly**: amounts can be shown in it, written "sat" |
| [173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) | Base32 address format for native v0-16 witness outputs | Bech32 addresses (`bc1q…`) | Deployed | **Yes** |
| [174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) | Partially Signed Bitcoin Transaction Format | Partly signed transactions (PSBT), passed between wallets and signers | Deployed | **Yes** |
| [175](https://github.com/bitcoin/bips/blob/master/bip-0175.mediawiki) | Pay to Contract Protocol | Payment whose address commits to a contract | Closed | No |
| [176](https://github.com/bitcoin/bips/blob/master/bip-0176.mediawiki) | Bits Denomination | "Bits" as a unit: 100 satoshis | Complete | No |
| [177](https://github.com/bitcoin/bips/blob/master/bip-0177.mediawiki) | Redefine Bitcoin's Base Unit | Calls the smallest unit a bitcoin, without decimals | Draft | No |
| [178](https://github.com/bitcoin/bips/blob/master/bip-0178.mediawiki) | Version Extended WIF | Private key text that names its address type | Draft | No |
| [179](https://github.com/bitcoin/bips/blob/master/bip-0179.mediawiki) | Name for payment recipient identifiers | Suggests "invoice" as the word for address | Complete | No |
| [180](https://github.com/bitcoin/bips/blob/master/bip-0180.mediawiki) | Block size/weight fraud proof | Proves to light clients that a block is too big | Closed | — |
| [197](https://github.com/bitcoin/bips/blob/master/bip-0197.mediawiki) | Hashed Time-Locked Collateral Contract | Loan contracts secured by hashes and time locks | Draft | No |
| [199](https://github.com/bitcoin/bips/blob/master/bip-0199.mediawiki) | Hashed Time-Locked Contract transactions | Payment for a secret, refunded after a deadline (HTLC) | Closed | No |
| [300](https://github.com/bitcoin/bips/blob/master/bip-0300.mediawiki) | Hashrate Escrows (Consensus layer) | Sidechain withdrawals decided by miners | Draft | — |
| [301](https://github.com/bitcoin/bips/blob/master/bip-0301.mediawiki) | Blind Merged Mining (Consensus layer) | Miners earn from sidechains without running them | Draft | — |
| [310](https://github.com/bitcoin/bips/blob/master/bip-0310.mediawiki) | Stratum protocol extensions | Extensions to the protocol between miners and pools | Draft | — |
| [320](https://github.com/bitcoin/bips/blob/master/bip-0320.mediawiki) | nVersion bits for general purpose use | Leaves 16 bits of a block's version free for miners | Draft | — |
| [321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki) | URI Scheme | `bitcoin:` links for all kinds of payment; replaces BIP21 | Complete | **Partly**: links with an address in them, as BIP21; other payment instructions are not used |
| [322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) | Generic Signed Message Format | Signed messages for every address type, Taproot included | Complete | No |
| [323](https://github.com/bitcoin/bips/blob/master/bip-0323.mediawiki) | 24 nVersion bits for general purpose use | Leaves 24 bits of a block's version free for miners | Draft | — |
| [324](https://github.com/bitcoin/bips/blob/master/bip-0324.mediawiki) | Version 2 P2P Encrypted Transport Protocol | Encrypted connections between nodes | Deployed | — |
| [325](https://github.com/bitcoin/bips/blob/master/bip-0325.mediawiki) | Signet | Signet, a test network whose blocks are signed | Complete ¹ (now Deployed) | **Yes**, the public one; block signatures are not checked |
| [326](https://github.com/bitcoin/bips/blob/master/bip-0326.mediawiki) | Anti-fee-sniping in taproot transactions | Fee-sniping protection for Taproot that helps contracts' privacy | Draft | No: always sets the lock time to the block height |
| [327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki) | MuSig2 for BIP340-compatible Multi-Signatures | Several signers make one Schnorr signature (MuSig2) | Deployed | No |
| [328](https://github.com/bitcoin/bips/blob/master/bip-0328.mediawiki) | Derivation Scheme for MuSig2 Aggregate Keys | Derives addresses from a MuSig2 key | Complete | No |
| [329](https://github.com/bitcoin/bips/blob/master/bip-0329.mediawiki) | Wallet Labels Export Format | File format to move labels between wallets | Draft | No |
| [330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) | Transaction announcements reconciliation | Announces transactions between nodes with less data | Draft | — |
| [331](https://github.com/bitcoin/bips/blob/master/bip-0331.mediawiki) | Ancestor Package Relay | Nodes ask for a transaction along with its unconfirmed parents | Draft | — |
| [332](https://github.com/bitcoin/bips/blob/master/bip-0332.md) | Stale Tip Relay | Nodes tell each other about recent blocks that lost out | Draft ² | — |
| [333](https://github.com/bitcoin/bips/blob/master/bip-0333.md) | BIP324 One-Byte Message Type ID Alias Assignment | One-byte names for message types on encrypted links | Draft ² | — |
| [337](https://github.com/bitcoin/bips/blob/master/bip-0337.mediawiki) | Compressed Transactions | Smaller encoding for transactions | Draft | No |
| [338](https://github.com/bitcoin/bips/blob/master/bip-0338.mediawiki) | Disable transaction relay message | Turns off transaction relay on a connection | Closed | — |
| [339](https://github.com/bitcoin/bips/blob/master/bip-0339.mediawiki) | WTXID-based transaction relay | Announces transactions by the id that includes the witness | Deployed | — |
| [340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) | Schnorr Signatures for secp256k1 | Schnorr signatures | Deployed | **Yes** |
| [341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) | Taproot: SegWit version 1 spending rules | Taproot: spend with one key or a hidden script | Deployed | **Partly**: key path only |
| [342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki) | Validation of Taproot Scripts | Rules for scripts inside Taproot | Deployed | No: no Taproot scripts |
| [343](https://github.com/bitcoin/bips/blob/master/bip-0343.mediawiki) | Mandatory activation of taproot deployment | Users' nodes insist on Taproot's activation | Closed | — |
| [345](https://github.com/bitcoin/bips/blob/master/bip-0345.mediawiki) | OP_VAULT | Opcode for vaults: a delay in which a theft can be stopped | Closed | — |
| [346](https://github.com/bitcoin/bips/blob/master/bip-0346.md) | OP_TXHASH | Opcode that hashes chosen parts of the transaction | Draft | — |
| [347](https://github.com/bitcoin/bips/blob/master/bip-0347.mediawiki) | OP_CAT in Tapscript | Opcode that joins two pieces of data | Complete | — |
| [348](https://github.com/bitcoin/bips/blob/master/bip-0348.md) | CHECKSIGFROMSTACK | Opcode that checks a signature on any data | Draft | — |
| [349](https://github.com/bitcoin/bips/blob/master/bip-0349.md) | OP_INTERNALKEY | Opcode that gives a script its Taproot internal key | Draft | — |
| [350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) | Bech32m format for v1+ witness addresses | Bech32m addresses for Taproot and later (`bc1p…`) | Deployed | **Yes** |
| [351](https://github.com/bitcoin/bips/blob/master/bip-0351.mediawiki) | Private Payments | Private payments announced on the chain by a payment code | Draft ¹ (now Closed) | No |
| [352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) | Silent Payments | Silent payments: one public address, a new output each time | Complete | No |
| [353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki) | DNS Payment Instructions | Pay to a name like user@domain, looked up in DNS | Complete | No |
| [360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | Pay-to-Merkle-Root (P2MR) | Taproot-like output without the key path, against quantum attacks | Draft | — |
| [361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) | Post Quantum Migration and Legacy Signature Sunset | Plan to phase out signatures a quantum computer could break | Draft | — |
| [370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) | PSBT Version 2 | PSBT version 2, where inputs and outputs can be added | Deployed | No: PSBT version 0 only |
| [371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki) | Taproot Fields for PSBT | Taproot fields in a PSBT | Deployed | **Partly**: key path fields |
| [372](https://github.com/bitcoin/bips/blob/master/bip-0372.mediawiki) | Pay-to-contract tweak fields for PSBT | PSBT fields for keys that commit to a contract | Draft | No |
| [373](https://github.com/bitcoin/bips/blob/master/bip-0373.mediawiki) | MuSig2 PSBT Fields | PSBT fields for MuSig2 | Complete | No |
| [374](https://github.com/bitcoin/bips/blob/master/bip-0374.mediawiki) | Discrete Log Equality Proofs | Proof that two keys share the same secret | Draft | No |
| [375](https://github.com/bitcoin/bips/blob/master/bip-0375.mediawiki) | Sending Silent Payments with PSBTs | Paying a silent payment address with a PSBT | Draft | No |
| [376](https://github.com/bitcoin/bips/blob/master/bip-0376.mediawiki) | Spending Silent Payment outputs with PSBTs | Spending silent payment coins with a PSBT | Draft | No |
| [379](https://github.com/bitcoin/bips/blob/master/bip-0379.md) | Miniscript | Structured language for spending conditions (Miniscript) | Draft ¹ (now Deployed) | No |
| [380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki) | Output Script Descriptors General Operation | Output descriptors: text that describes a wallet's addresses | Deployed | **Partly**: accounts with an extended public key, checksum included; no single keys |
| [381](https://github.com/bitcoin/bips/blob/master/bip-0381.mediawiki) | Non-Segwit Output Script Descriptors | Descriptors for legacy scripts: `pk`, `pkh`, `sh` | Deployed | **Partly**: `pkh`, and `sh` around SegWit |
| [382](https://github.com/bitcoin/bips/blob/master/bip-0382.mediawiki) | Segwit Output Script Descriptors | Descriptors for SegWit: `wpkh`, `wsh` | Deployed | **Partly**: `wpkh`, and `wsh` around `sortedmulti` |
| [383](https://github.com/bitcoin/bips/blob/master/bip-0383.mediawiki) | Multisig Output Script Descriptors | Descriptors for multisig: `multi`, `sortedmulti` | Deployed | **Partly**: `sortedmulti` in `wsh` or `sh(wsh)`, 2 to 15 keys |
| [384](https://github.com/bitcoin/bips/blob/master/bip-0384.mediawiki) | combo() Output Script Descriptors | Descriptor for all address types of one key: `combo` | Deployed | No |
| [385](https://github.com/bitcoin/bips/blob/master/bip-0385.mediawiki) | raw() and addr() Output Script Descriptors | Descriptors for a raw script or an address: `raw`, `addr` | Deployed | No |
| [386](https://github.com/bitcoin/bips/blob/master/bip-0386.mediawiki) | tr() Output Script Descriptors | Descriptor for Taproot: `tr` | Deployed | **Partly**: one key, no scripts |
| [387](https://github.com/bitcoin/bips/blob/master/bip-0387.mediawiki) | Tapscript Multisig Output Script Descriptors | Descriptors for multisig inside Taproot | Deployed | No |
| [388](https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki) | Wallet Policies for Descriptor Wallets | Short wallet descriptions that a signing device can show | Complete | **Partly**: used with Ledger; `/**` is read in descriptors |
| [389](https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki) | Multipath Descriptor Key Expressions | One descriptor for receive and change addresses: `<0;1>` | Draft ¹ (now Deployed) | **Partly**: only `/<0;1>/*` |
| [390](https://github.com/bitcoin/bips/blob/master/bip-0390.mediawiki) | musig() Descriptor Key Expression | MuSig2 keys in descriptors: `musig` | Draft | No |
| [391](https://github.com/bitcoin/bips/blob/master/bip-0391.mediawiki) | Binary Output Descriptors | Descriptors in a compact binary form | Closed | No |
| [392](https://github.com/bitcoin/bips/blob/master/bip-0392.mediawiki) | Silent Payment Output Script Descriptors | Descriptors for silent payments | Draft | No |
| [393](https://github.com/bitcoin/bips/blob/master/bip-0393.mediawiki) | Output Script Descriptor Annotations | Hints in a descriptor, such as the block to scan from | Draft | No |
| [394](https://github.com/bitcoin/bips/blob/master/bip-0394.mediawiki) | rawtr() Output Script Descriptors | Descriptor for a Taproot output key as it is: `rawtr` | Deployed ² | No |
| [431](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki) | Topology Restrictions for Pinning | Relay rules that keep others from blocking a fee bump | Draft | No: makes version 2 transactions only |
| [433](https://github.com/bitcoin/bips/blob/master/bip-0433.mediawiki) | Pay to Anchor (P2A) | Output anyone can spend, to add a fee later (P2A) | Draft ¹ (now Deployed) | No: warns when paying to one |
| [434](https://github.com/bitcoin/bips/blob/master/bip-0434.md) | Peer Feature Negotiation | Nodes agree on optional features | Complete | — |
| [440](https://github.com/bitcoin/bips/blob/master/bip-0440.mediawiki) | Varops Budget For Script Runtime Constraint | Limits the computing cost of scripts | Draft | — |
| [441](https://github.com/bitcoin/bips/blob/master/bip-0441.mediawiki) | Restoration of disabled script (Tapleaf 0xC2) | Brings back disabled opcodes in a new kind of Taproot script | Draft | — |
| [442](https://github.com/bitcoin/bips/blob/master/bip-0442.md) | OP_PAIRCOMMIT | Opcode that hashes a pair of values together | Draft | — |
| [443](https://github.com/bitcoin/bips/blob/master/bip-0443.mediawiki) | OP_CHECKCONTRACTVERIFY | Opcode that carries data and conditions on to the next output | Draft | — |
| [445](https://github.com/bitcoin/bips/blob/master/bip-0445.md) | FROST Signing Protocol for BIP340 Signatures | A threshold of signers makes one Schnorr signature (FROST) | Draft ² | No |
| [446](https://github.com/bitcoin/bips/blob/master/bip-0446.md) | OP_TEMPLATEHASH | Opcode that hashes the spending transaction, to fix it in advance | Draft | — |
| [448](https://github.com/bitcoin/bips/blob/master/bip-0448.md) | Taproot-native (Re)bindable Transactions | Bundles BIP446, 348 and 349 in one soft fork | Draft | — |
| [449](https://github.com/bitcoin/bips/blob/master/bip-0449.md) | OP_TWEAKADD - x-only key tweak addition | Opcode that tweaks a public key | Draft | — |
| [450](https://github.com/bitcoin/bips/blob/master/bip-0450.mediawiki) | Formosa—Seed encoding by themed mnemonic stories | Seed words as themed sentences | Draft | No |
| [451](https://github.com/bitcoin/bips/blob/master/bip-0451.md) | Dust UTXO Disposal Protocol | Gets rid of dust by giving it all to fees | Draft | No |
| [458](https://github.com/bitcoin/bips/blob/master/bip-0458.mediawiki) | Half-Aggregation of BIP 340 Signatures | Joins Schnorr signatures at half the size, without interaction | Draft ² | No |
| [459](https://github.com/bitcoin/bips/blob/master/bip-0459.mediawiki) | DahLIAS fully aggregated signatures for secp256k1 | Signers together make one signature for many inputs | Draft ² | No |
| [460](https://github.com/bitcoin/bips/blob/master/bip-0460.mediawiki) | CISA for Taproot Key Path Spends in SegWit v2 | One joint signature for the inputs of a transaction (SegWit v2) | Draft ² | — |
| [461](https://github.com/bitcoin/bips/blob/master/bip-0461.md) | Deterministic ECDSA Signatures | Same ECDSA signature every time, at most 70 bytes | Complete ² | No: signatures are deterministic, but not made short |
