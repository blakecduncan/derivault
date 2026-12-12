# Experimental recovery and signing

A private test package for replacing a signer while preserving an application's records. Nothing in this directory is exported by the published Derivault package. Use disposable inputs only. The signature scheme is [under audit](https://github.com/ethereum/lean-sphincs), and the account is a local integration fixture.

## Reproduce

Run from this directory with Node 24 and pnpm 10.34.9 on a [supported native platform](https://github.com/leanEthereum/leanVM/tree/bindings-v0.23.0/bindings/node). The first three checks after installation are offline.

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm typecheck
pnpm test
pnpm demo
pnpm test:evm
```

The last command additionally needs Bash, curl, shasum, Forge and Anvil. Tested with Foundry 1.7.1 and Solidity 0.8.39. The runner downloads the pinned Ethereum reference contract, its tests and compiler settings into a temporary directory. It verifies their SHA-256 checksums, runs the 36 reference tests, launches its own unforked Anvil on loopback and runs [the account exercise](evm/run.mjs). Forge can download the pinned compiler. The local chain has zero base fee. No provider credentials are needed.

## API boundaries

- [Browser entry](src/index.ts) exposes only phrase generation and an application vault. A new holder uses a generated 24-word test phrase. The vault accepts canonical or abbreviated English BIP-39 words with a valid checksum and an optional BIP-39 passphrase. Never send an existing wallet phrase to a website. The holder chooses the application, account index and record name from trusted context. An arbitrary web application must never receive the root or unrestricted vault handle.
- [Node entry](src/node.ts) uses native leanVM bindings and SQLite. The [offline walkthrough](src/demo.ts) shows generation, recovery, independent approval and proof of possession. Signing and records use different derivation purposes. Each device gets independent random entropy, wrapped with its own passkey PRF in a separate context. Passkey registration and user verification belong to the calling wallet.
- [Fixture account](evm/FixtureAccount.sol) checks the current signer, domain, epoch and payment nonce on a local EVM. A recovery signature can replace a device only with a second proof from that device. A suspension requires only recovery. Retired key IDs cannot rejoin. Once the first change succeeds, ECDSA never regains a role in this fixture. Epoch zero with an empty active key denotes legacy spending. At a later epoch, the empty key suspends all payments. A caller must read current state from the account. A local signature alone does not convey authority.

### Record example

After building, this works from the package directory in a WebCrypto runtime.

```js
import { generateRecoveryPhrase, openRecoveryVault } from "./dist/index.js";

const phrase = generateRecoveryPhrase(); // test only, held by the trusted controller
const scope = { app: "example.org/invoices", account: 0, record: "receipt-1" };
const source = openRecoveryVault(phrase);
const sealed = await source.seal(scope, new TextEncoder().encode("paid"));
source.close();

const restored = openRecoveryVault(phrase);
const receipt = await restored.open(scope, sealed);
restored.close();
```

The encrypted string does not contain the phrase or scope. Store the scope, the latest trusted version and recovery information independently. A matching old file can still authenticate. Applications need a current external checkpoint to reject rollback. Loss of old decryption material before migration cannot be repaired by a new signer.

## Formats and pins

| Part | What can be reproduced |
| --- | --- |
| [Draft ERC-8499](https://github.com/ethereum/ERCs/blob/5e3b94f9487900962002d7daa7b3310e799a78e3/ERCS/erc-8499.md) | Tested subset of the secret derivations. HKDF-SHA512 with separate stateless signing and labelled application purposes. The tests cover 11 published values. No claim of full mnemonic wallet or SLH-DSA conformance. |
| [Encrypted records](src/envelope.ts) | Custom prefix `dv2.1.` for records or `dv2.device.1.` for device entropy, then lowercase hex of a fresh 32-byte salt, 12-byte IV and AES-256-GCM ciphertext with a 16-byte tag. Prefix and contextual ID are bound via HKDF info and authenticated data. Independent test fixtures pin the format. |
| [leanSPHINCS](https://github.com/ethereum/lean-sphincs/tree/e03316dff00781c6e11a9ddaba15d3f6b63a87d5) | Standard b10 profile, 32-byte seed, 36-byte public key and 5,646-byte signature. The local signing type uses an intentionally invalid example domain. ERC-8499 does not specify a compatible leanSPHINCS name. Preserve this mapping for old test records when changing profiles. |
| [Draft EIP-8141](https://github.com/ethereum/EIPs/blob/745181a246d369f417fdf1f5bc07ca01a494bd68/EIPS/eip-8141.md) | Resolved claims and a narrow offline three-frame transfer with specified fees, limits, verifier address and fixed-length proof elision. Digest and witness hash are checked against an independent Foundry encoding. The trial does not broadcast that transaction or exercise a frame-enabled execution client. |

## Recovery limits

A retained credential with a copy of its device envelope can still sign. The contract decides whether to accept the signature. A retained old credential plus old ciphertext can still reveal old records. Neither changing a role nor re-encrypting a new copy revokes those copies. A leaked recovery root threatens both the recovery signer and its application records. The device secret, recovery phrase, PRF and local request database must be kept out of logs. A vault close clears the root on a best-effort basis. JavaScript and the native signer provide no guarantee of complete memory erasure.

The [standard profile](https://github.com/ethereum/lean-sphincs/blob/ed97c8c44878621a2963a12f8cd9d51c61546e8e/README.md) allows at most 340,000 signing requests. [The ledger](src/budget.ts) reserves before native signing, including repeats and failed attempts. A fresh holder can recover application records without the ledger. A restored signer requires its trusted ledger. Never reset a counter or restore a database snapshot as if it were current. The fixture epoch gives a lower bound for completed recovery changes. It cannot detect missing retries, every rollback or parallel independent copies of a key. A shared authoritative ledger and protection against rollback are unsolved outside this local trust model.

This prototype uses a single trusted controller. There is no production authenticator policy, cross-device synchronization, application permission prompt, independent audit or EOA upgrade. Legacy stealth addresses, RAILGUN proofs, key exchange and past ciphertext have separate security properties. This package makes no wallet-wide post-quantum guarantee.
