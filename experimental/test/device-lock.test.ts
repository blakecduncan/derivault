import { describe, expect, it } from "vitest";
import { unwrapDevice, wrapDevice } from "../src/device-lock.js";
import { envelope } from "../src/envelope.js";

const context = "31337:account1:device1";
const entropy = new Uint8Array(32).fill(77);
const prf = Uint8Array.from({ length: 32 }, (_, i) => i);

// Independent Node hkdfSync + createCipheriv fixture. Salt 80..9f, IV a0..ab,
// UTF-8 info and AAD "dv2.device.1.31337:account1:device1".
const prefix = "dv2.device.1.";
const locked = prefix +
  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaab" +
  "4198ab8ab13f16aee976f4d75ff4b35e21fe2aaff1f1e36eec61fb47557789d173e530d5b7d6427c2037b0d0053f1154";

describe("device lock", () => {
  it("opens the independent fixture and supports a fresh lock without exposing caller buffers", async () => {
    const opened = await unwrapDevice(prf, context, locked);
    expect(opened).toEqual(entropy);
    const material = prf.slice();
    const pending = wrapDevice(material, context, opened);
    material.fill(0);
    opened.fill(0);
    const fresh = await pending;
    expect(fresh).not.toEqual(await wrapDevice(prf, context, entropy));
    expect(await unwrapDevice(prf, context, fresh)).toEqual(entropy);
  });

  it("binds the credential, account context and device domain", async () => {
    for (const wrong of ["1:account1:device1", "31337:account2:device1", "31337:account1:device2"]) {
      await expect(unwrapDevice(prf, wrong, locked)).rejects.toMatchObject({ name: "OperationError" });
    }
    await expect(unwrapDevice(entropy, context, locked)).rejects.toMatchObject({ name: "OperationError" });
    // Even substituting a known prefix and using identical input key material
    // cannot reclassify a device lock as a record.
    const records = envelope("dv2.1.", 0, 1024 * 1024);
    await expect(records.open(prf, context, locked.replace(prefix, "dv2.1.")))
      .rejects.toMatchObject({ name: "OperationError" });
  });

  it("requires an exact 32-byte PRF, device secret and plaintext size", async () => {
    for (const size of [0, 31, 33, 64]) {
      const malformed = new Uint8Array(size);
      await expect(wrapDevice(malformed, context, entropy)).rejects.toThrow();
      await expect(wrapDevice(prf, context, malformed)).rejects.toThrow();
      await expect(unwrapDevice(malformed, context, locked)).rejects.toThrow();
    }
    for (const malformed of ["", "a".repeat(1025), "é".repeat(513), "\ud800"]) {
      await expect(wrapDevice(prf, malformed, entropy)).rejects.toThrow();
      await expect(unwrapDevice(prf, malformed, locked)).rejects.toThrow();
    }
  });

  it("rejects damaged, extended, noncanonical and unknown device envelopes", async () => {
    for (const malformed of [
      locked.slice(0, -2), locked + "00", locked.replace("ab", "AB"),
      locked.replace("1.", "2."), locked.replace(prefix, "dv2.1."), locked.slice(0, -1) + "5",
    ]) {
      await expect(unwrapDevice(prf, context, malformed)).rejects.toThrow();
    }
  });
});
