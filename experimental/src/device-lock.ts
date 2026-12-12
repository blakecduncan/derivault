import { envelope } from "./envelope.js";

const lock = envelope("dv2.device.1.", 32, 32);

/**
 * Protect a freshly generated device secret using the current credential's
 * PRF output. The caller supplies trusted chain, account and key identity.
 * Keep recovery material separate. A credential copy can still unlock its
 * old envelope, so check current account permission before using the device.
 */
export function wrapDevice(prf: Uint8Array, context: string, entropy: Uint8Array): Promise<string> {
  return lock.seal(prf, context, entropy);
}

/** Caller owns the returned bytes and should clear them after deriving the device signer. */
export function unwrapDevice(prf: Uint8Array, context: string, locked: string): Promise<Uint8Array> {
  return lock.open(prf, context, locked);
}
