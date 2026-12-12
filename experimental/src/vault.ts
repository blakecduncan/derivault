import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { envelope, label, validText } from "./envelope.js";

const salt = new TextEncoder().encode("HBKD/v1");
const STATELESS = 1;
const APPLICATION = 3;

/** Generate a new, independent English phrase. Never ask for an existing wallet seed. */
export function generateRecoveryPhrase(): string {
  return generateMnemonic(wordlist, 256);
}

// Draft ERC-8499, ethereum/ERCs at 5e3b94f9. The low-level functions are
// internal to this module and the published-vector tests.
function entropyRoot(entropy: Uint8Array) {
  if (!(entropy instanceof Uint8Array) || entropy.length < 32) throw Error("Invalid root material");
  return extract(sha512, entropy, salt);
}

function phraseRoot(phrase: string, passphrase = "") {
  if (!validText(phrase) || !validText(passphrase)) throw Error("Invalid recovery input");
  // The first four letters uniquely identify each English BIP-39 word.
  const words = phrase.normalize("NFKD").trim().toLowerCase().split(/\s+/u);
  if (words.length > 24) throw Error("Invalid recovery phrase");
  const canonical = words.map(word =>
    word.length === 4 ? wordlist.find(candidate => candidate.startsWith(word)) ?? word : word,
  ).join(" ");
  if (!validateMnemonic(canonical, wordlist)) throw Error("Invalid recovery phrase");
  const seed = mnemonicToSeedSync(canonical, passphrase);
  try {
    return entropyRoot(seed);
  } finally {
    seed.fill(0);
  }
}

function derive(root: Uint8Array, purpose: 1 | 3, account: number, name: string, size = 32) {
  if (!(root instanceof Uint8Array) || root.length !== 64) throw Error("Invalid root");
  if (!Number.isInteger(account) || account < 0 || account > 0xffffffff) throw Error("Invalid account");
  if (!Number.isInteger(size) || size < 32 || size > 16320) throw Error("Invalid length");
  const bytes = label(name, 255);
  if (purpose === STATELESS) {
    const slh = /^SLH-DSA-(?:SHA2|SHAKE)-(128|192|256)[sf]$/.exec(name);
    if (/[^!-~]/.test(name) || (slh ? size !== 3 * Number(slh[1]) / 8 : !/^[^/]+\/.+/.test(name))) {
      throw Error("Invalid stateless key type or length");
    }
  } else if (purpose !== APPLICATION) {
    throw Error("Unsupported purpose");
  }
  const info = new Uint8Array(8 + bytes.length);
  const view = new DataView(info.buffer);
  info[0] = purpose;
  view.setUint32(1, account);
  view.setUint16(5, size);
  info[7] = bytes.length;
  info.set(bytes, 8);
  return expand(sha512, root, info, size);
}

/** @internal Public test vectors only. Never re-export from a package entry. */
export const hbkd = { phraseRoot, entropyRoot, derive };

function signer(root: Uint8Array, account: number, keyType: string) {
  try {
    return derive(root, STATELESS, account, keyType);
  } finally {
    root.fill(0);
  }
}

/** @internal Only the recovery authority uses this branch. */
export function recoverySigningSeed(phrase: string, account: number, keyType: string, passphrase = "") {
  return signer(phraseRoot(phrase, passphrase), account, keyType);
}

/** @internal Use fresh device entropy. The caller owns and must clear both buffers. */
export function deviceSigningSeed(entropy: Uint8Array, account: number, keyType: string) {
  return signer(entropyRoot(entropy), account, keyType);
}

export interface RecordScope {
  readonly app: string;
  readonly account: number;
  readonly record: string;
}

export interface RecoveryVault {
  seal(scope: RecordScope, value: Uint8Array): Promise<string>;
  open(scope: RecordScope, sealed: string): Promise<Uint8Array>;
  close(): void;
}

const records = envelope("dv2.1.", 0, 1024 * 1024);

/**
 * Trusted holder only. App labels separate keys, they do not authenticate callers.
 * close() discards the root and prevents pending calls from returning results.
 * JavaScript cannot guarantee erasure of phrase strings or runtime copies.
 */
export function openRecoveryVault(phrase: string, passphrase = ""): RecoveryVault {
  const root = phraseRoot(phrase, passphrase);
  let closed = false;
  async function withRecord<T extends Uint8Array | string>(
    { app, account, record }: RecordScope,
    operation: (key: Uint8Array, id: string) => Promise<T>,
  ) {
    if (closed) throw Error("Recovery vault is closed");
    // The application and account are bound by the ERC derivation. Record ID
    // and format version are bound by the authenticated envelope.
    const appKey = derive(root, APPLICATION, account, app);
    try {
      const output = await operation(appKey, record);
      if (closed) {
        if (output instanceof Uint8Array) output.fill(0);
        throw Error("Recovery vault is closed");
      }
      return output;
    } finally {
      appKey.fill(0);
    }
  }
  return {
    seal: (scope, value) => withRecord(scope, (key, id) => records.seal(key, id, value)),
    open: (scope, sealed) => withRecord(scope, (key, id) => records.open(key, id, sealed)),
    close() {
      closed = true;
      root.fill(0);
    },
  };
}
