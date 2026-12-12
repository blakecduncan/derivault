import {
  encodeAbiParameters,
  getAddress,
  isAddress,
  keccak256,
  parseAbiParameters,
  stringToHex,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
} from "viem";
import { openBudget } from "./budget.js";
import { unwrapDevice, wrapDevice } from "./device-lock.js";
import { createSigner, LEAN_KEY_TYPE, type Signer } from "./signer.js";
import { deviceSigningSeed, generateRecoveryPhrase, recoverySigningSeed } from "./vault.js";
import { signFrame } from "./frame.js";

/** Trusted wallet settings. Account index selects the ERC-8499 branch. */
export interface AccountScope {
  readonly origin: string;
  readonly chainId: bigint;
  readonly account: Address;
  readonly index: number;
}

export interface Authority extends AccountScope {
  readonly recovery: Hex;
}

/** Read these live from the account before approving, never from a restored backup. */
export interface DeviceState {
  readonly epoch: bigint;
  readonly active: Hex;
}

export interface Payment extends DeviceState {
  readonly nonce: bigint;
  readonly to: Address;
  readonly value: bigint;
}

export interface LockedDevice {
  readonly keyId: Hex;
  readonly sealed: string;
}

function uint(value: bigint) {
  if (typeof value !== "bigint" || value < 0n || value >= 1n << 256n) throw Error("Invalid uint256");
  return value;
}

function id(value: Hex, allowZero = false): Hex {
  if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/.test(value) || (!allowZero && value === zeroHash)) {
    throw Error("Expected canonical 32-byte key ID");
  }
  return value;
}

function recipient(address: Address) {
  if (!isAddress(address)) throw Error("Invalid address");
  const parsed = getAddress(address);
  if (parsed === zeroAddress) throw Error("Zero address");
  return parsed;
}

function normalize(input: AccountScope): AccountScope {
  const { origin, chainId, account, index } = input;
  if (typeof origin !== "string" || new URL(origin).origin !== origin || !origin.startsWith("https://")) {
    throw Error("Expected canonical HTTPS origin");
  }
  if (!uint(chainId) || !Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw Error("Invalid chain or account index");
  }
  return { origin, chainId, account: recipient(account), index };
}

function tag(label: string) {
  return keccak256(stringToHex("derivault.lab.v2/" + label));
}

export function accountDomain(scope: Authority): Hex {
  const { chainId, account, index, origin } = normalize(scope);
  return keccak256(encodeAbiParameters(
    parseAbiParameters("bytes32, uint256, address, uint32, bytes32, bytes32"),
    [tag("account"), chainId, account, index, keccak256(stringToHex(origin)), id(scope.recovery)],
  ));
}

// Versioned local account protocol, mirrored independently in evm/FixtureAccount.sol.
// The new device and recovery holder sign distinct intents for the same transition.
export function changeDigest(scope: Authority, state: DeviceState, next: Hex, role: "recover" | "accept") {
  const active = id(state.active, true);
  const suspendingLegacy = state.epoch === 0n && active === zeroHash && next === zeroHash;
  if ((next === active && !suspendingLegacy) || next === scope.recovery || (role === "accept" && next === zeroHash)) {
    throw Error("Invalid device transition");
  }
  return keccak256(encodeAbiParameters(
    parseAbiParameters("bytes32, bytes32, uint256, bytes32, bytes32"),
    [tag(role), accountDomain(scope), uint(state.epoch), active, id(next, true)],
  ));
}

export function paymentDigest(scope: Authority, request: Payment) {
  if (!uint(request.value)) throw Error("Expected a positive payment");
  return keccak256(encodeAbiParameters(
    parseAbiParameters("bytes32, bytes32, uint256, bytes32, uint256, address, uint256"),
    [tag("pay"), accountDomain(scope), uint(request.epoch), id(request.active, true),
      uint(request.nonce), recipient(request.to), request.value],
  ));
}

function deviceHandle(scope: Authority, signer: Signer) {
  const keyId = signer.keyId;
  return Object.freeze({
    keyId,
    accept(state: DeviceState) {
      return signer.sign(changeDigest(scope, state, keyId, "accept"));
    },
    pay(request: Payment) {
      if (request.active !== keyId) throw Error("Device is not active");
      return signer.sign(paymentDigest(scope, request));
    },
    signTransferFrame(request: Pick<Payment, "active" | "nonce" | "to" | "value">) {
      if (request.active !== keyId) throw Error("Device is not active");
      return signFrame({
        chainId: scope.chainId, account: scope.account, keyId,
        nonce: request.nonce, to: request.to, value: request.value,
      }, signer);
    },
  });
}

/**
 * Local Node fixture. A missing counter on restore is fatal. Only methods that
 * generate fresh random material can enroll a key in the persistent ledger.
 * The holder is trusted to keep its own ledger current and prevent rollback.
 */
export function openHolder(counterFile: string, limit?: number) {
  const budget = openBudget(counterFile, limit);
  async function load(seed: Uint8Array, expected?: Hex) {
    try {
      const signer = await createSigner(seed, budget);
      if (expected === undefined) {
        budget.enroll(signer.keyId);
      } else {
        if (id(expected) !== signer.keyId) throw Error("Restored identity does not match");
        budget.used(expected);
      }
      return signer;
    } finally {
      seed.fill(0);
    }
  }

  return Object.freeze({
    close: () => budget.close(),
    requests: (keyId: Hex) => budget.used(keyId),

    async createRecovery(settings: AccountScope) {
      const scope = normalize(settings);
      const phrase = generateRecoveryPhrase();
      const signer = await load(recoverySigningSeed(phrase, scope.index, LEAN_KEY_TYPE));
      return { phrase, authority: Object.freeze({ ...scope, recovery: signer.keyId }) };
    },

    async restoreRecovery(settings: Authority, phrase: string) {
      const scope = { ...normalize(settings), recovery: id(settings.recovery) };
      const signer = await load(recoverySigningSeed(phrase, scope.index, LEAN_KEY_TYPE), scope.recovery);
      const approve = (state: DeviceState, next: Hex) => {
        const snapshot = { epoch: state.epoch, active: state.active };
        // Every accepted change in this fixture required one recovery signature.
        // A newer epoch proves the ledger is stale. The reverse cannot prove
        // freshness because dropped or retried requests leave no chain record.
        if (BigInt(budget.used(signer.keyId)) < uint(snapshot.epoch)) {
          throw Error("Signing counter predates account state");
        }
        return signer.sign(changeDigest(scope, snapshot, next, "recover"));
      };
      return Object.freeze({
        keyId: signer.keyId,
        replace(state: DeviceState, next: Hex) {
          return approve(state, id(next));
        },
        revoke(state: DeviceState) {
          return approve(state, zeroHash);
        },
      });
    },

    async createDevice(settings: Authority, prf: Uint8Array): Promise<LockedDevice> {
      const scope = { ...normalize(settings), recovery: id(settings.recovery) };
      if (!(prf instanceof Uint8Array) || prf.length !== 32) throw Error("Expected a 32-byte PRF result");
      const entropy = crypto.getRandomValues(new Uint8Array(32));
      const unlock = new Uint8Array(prf);
      try {
        const signer = await load(deviceSigningSeed(entropy, scope.index, LEAN_KEY_TYPE));
        const context = accountDomain(scope) + "/" + signer.keyId;
        const sealed = await wrapDevice(unlock, context, entropy);
        return Object.freeze({ keyId: signer.keyId, sealed });
      } finally {
        entropy.fill(0);
        unlock.fill(0);
      }
    },

    async unlockDevice(settings: Authority, prf: Uint8Array, locked: LockedDevice) {
      const scope = { ...normalize(settings), recovery: id(settings.recovery) };
      const keyId = id(locked.keyId);
      const entropy = await unwrapDevice(prf, accountDomain(scope) + "/" + keyId, locked.sealed);
      try {
        const signer = await load(deviceSigningSeed(entropy, scope.index, LEAN_KEY_TYPE), keyId);
        return deviceHandle(scope, signer);
      } finally {
        entropy.fill(0);
      }
    },
  });
}
