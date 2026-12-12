import { bytesToHex } from "@noble/hashes/utils.js";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { describe, expect, it } from "vitest";
import { generateRecoveryPhrase, openRecoveryVault } from "../src/index.js";
import { deviceSigningSeed, hbkd, recoverySigningSeed } from "../src/vault.js";

// Public fixtures, ethereum/ERCs at 5e3b94f9487900962002d7daa7b3310e799a78e3.
const phrase = "abandon ".repeat(23) + "art";
const device = Uint8Array.from({ length: 32 }, (_, i) => 32 + i);
const type = "example.org/stateless/v1";
const scope = { app: "example.app.gas", account: 0, record: "invoice/1" };
const data = new TextEncoder().encode("invoice\0paid");

describe("draft ERC-8499", () => {
  it("matches the published roots, stateless seeds and application secrets", () => {
    const root = hbkd.phraseRoot(phrase);
    expect(bytesToHex(root)).toBe(
      "31a48aa502c800ed2e98d6ea19e8121861876ac755601b53f3772c4c910cc292" +
      "e8f1650268f6df3f7b7f030536b6b4e55a13b0d673b24e7e6a8fdecb9c5854ed",
    );
    expect(bytesToHex(recoverySigningSeed(phrase, 0, type))).toBe(
      "d724df7121d82fbc67c21468830ca1863081352c1391e18b7e1ffa888a95f246",
    );
    expect(bytesToHex(recoverySigningSeed(phrase, 1, type))).toBe(
      "702abeccf825b2a720f7164ba6a907047ae27f95fe397e859ce04c80abd7c63b",
    );
    expect(bytesToHex(hbkd.derive(root, 3, 0, scope.app))).toBe(
      "4a50286a3a17be26017002484f0e99f10b6a19bc6202fbc3f079760fd9b1c000",
    );
    expect(bytesToHex(hbkd.derive(root, 3, 0, scope.app, 48))).toBe(
      "12e34297e10e77196669049b009d5979ea993bd5f5bbc94fcf3f1fc9ed5b82ee625c3c751825ca788a9ccb7fc31422ea",
    );
    expect(bytesToHex(hbkd.derive(hbkd.phraseRoot(phrase, "TREZOR"), 3, 0, scope.app))).toBe(
      "63cf757802534428b39551535e5560831be70a5996f1eab6240d399a0798c151",
    );
    expect(bytesToHex(hbkd.derive(root, 1, 0, "SLH-DSA-SHA2-128s", 48))).toBe(
      "9a4f5ec07d81f8f9b5ad67afe96d81793158212491f532a49a3139ac24e971059feb56347e8b95e5c18e1879d3ecf3bd",
    );
    expect(bytesToHex(hbkd.derive(root, 1, 0, "SLH-DSA-SHAKE-256s", 96))).toBe(
      "0771852b79bc31a74ed79f000965b5c36263e098f19def34204fdcefad597187" +
      "e11fbe0ccf0aa665307ab0becd1d7183af5c2a3f8c136e6976161b6d6fe9e4ac" +
      "be4e3fe70e626bafe1538ed6c50cdffe7918192469ce47798357d6ca901f3d78",
    );
    const local = hbkd.entropyRoot(device);
    expect(bytesToHex(local)).toBe(
      "719bbea6f6e3bec595afff3dccc8558972a4aa4893a654ce6b793616eab6f3d5" +
      "c18887c81e3a4009c5488c1070b86a65e6bb32279473b8d8a21548e8d02fc07a",
    );
    expect(bytesToHex(deviceSigningSeed(device, 0xffffffff, type))).toBe(
      "378b8c43ad96699148d8ea3c076901654ac7152fde1652f66b7649f8300d6c76",
    );
    expect(bytesToHex(hbkd.derive(local, 3, 0xffffffff, scope.app))).toBe(
      "dadb75da4b8194cfac6575b65705b93e5343172e4c2ed271e2e3627ffadfa950",
    );
  });

  it("keeps signing independent of same-named applications and preserves UTF-8 labels", () => {
    const root = hbkd.phraseRoot(phrase);
    expect(hbkd.derive(root, 1, 0, type)).not.toEqual(hbkd.derive(root, 3, 0, type));
    expect(hbkd.derive(root, 3, 0, "é")).not.toEqual(hbkd.derive(root, 3, 0, "e\u0301"));
    expect(hbkd.derive(root, 3, 0, "🧾")).toHaveLength(32);
  });

  it("normalizes English words, abbreviations and BIP-39 passphrases without trimming the passphrase", () => {
    expect(recoverySigningSeed(" ABAN\n".repeat(23) + "ART", 0, type, "é")).toEqual(
      recoverySigningSeed(phrase, 0, type, "e\u0301"),
    );
    expect(recoverySigningSeed(phrase, 0, type, " ")).not.toEqual(recoverySigningSeed(phrase, 0, type));
  });

  it("rejects malformed credentials, unsupported types, lengths and out-of-range accounts", () => {
    const root = hbkd.entropyRoot(device);
    expect(() => openRecoveryVault(phrase.replace("art", "abandon"))).toThrow();
    expect(() => openRecoveryVault(phrase.replace("art", "UNKNOWN"))).toThrow();
    expect(() => openRecoveryVault(phrase, "\ud800")).toThrow();
    expect(() => deviceSigningSeed(device.slice(1), 0, type)).toThrow();
    expect(() => hbkd.derive(root.slice(1), 3, 0, scope.app)).toThrow();
    for (const account of [-1, 2 ** 32, 0.1, NaN]) {
      expect(() => hbkd.derive(root, 1, account, type)).toThrow();
    }
    for (const size of [31, 16321, 32.1]) {
      expect(() => hbkd.derive(root, 3, 0, scope.app, size)).toThrow();
    }
    for (const name of ["", "example.org/a b", "example.org/🔑", "x/".repeat(128), "xmss", "SLH-DSA-SHA2-128s"]) {
      expect(() => hbkd.derive(root, 1, 0, name)).toThrow();
    }
    for (const name of ["", "é".repeat(128), "\ud800"]) {
      expect(() => hbkd.derive(root, 3, 0, name)).toThrow();
    }
  });
});

describe("portable records", () => {
  // Independent vector from Node hkdfSync + createCipheriv over the published
  // 32-byte app secret, salt 00..1f, IV 20..2b and UTF-8 info/AAD dv2.1.invoice/1.
  const fixture = "dv2.1.000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
    "202122232425262728292a2b8f09c91c3d9c1c36a0e17f5f3b0c0d9c1b0980c5cd5ee5c2717308df";

  it("opens an independently encrypted fixture", async () => {
    expect(await openRecoveryVault(phrase).open(scope, fixture)).toEqual(data);
  });

  it("takes a snapshot, randomizes each copy and restores after the source closes", async () => {
    const words = generateRecoveryPhrase();
    expect(words.split(" ")).toHaveLength(24);
    expect(validateMnemonic(words, wordlist)).toBe(true);
    const vault = openRecoveryVault(words);
    const input = data.slice();
    const pending = vault.seal(scope, input);
    input.fill(0);
    const encrypted = await pending;
    expect(await vault.seal(scope, data)).not.toBe(encrypted);
    vault.close();
    const fresh = openRecoveryVault(words);
    expect(await fresh.open(scope, encrypted)).toEqual(data);
    expect(await fresh.open(scope, await fresh.seal(scope, new Uint8Array()))).toHaveLength(0);
  });

  it("requires the correct recovery material, application, account and record", async () => {
    const vault = openRecoveryVault(phrase);
    for (const wrong of [{ app: "example.app.other" }, { record: "invoice/2" }, { account: 1 }]) {
      await expect(vault.open({ ...scope, ...wrong }, fixture)).rejects.toMatchObject({ name: "OperationError" });
    }
    await expect(openRecoveryVault(phrase, "wrong").open(scope, fixture)).rejects.toMatchObject({ name: "OperationError" });
    await expect(openRecoveryVault(generateRecoveryPhrase()).open(scope, fixture)).rejects.toMatchObject({ name: "OperationError" });
  });

  it("rejects modified salt, IV, payload, tag, encoding, length and version", async () => {
    const vault = openRecoveryVault(phrase);
    for (const offset of [6, 6 + 2 * 32, 6 + 2 * 44, fixture.length - 1]) {
      const altered = fixture.slice(0, offset) + (fixture[offset] === "0" ? "1" : "0") + fixture.slice(offset + 1);
      await expect(vault.open(scope, altered)).rejects.toMatchObject({ name: "OperationError" });
    }
    for (const invalid of ["", "dv2.1.00", fixture.slice(0, -1), fixture.replace("a", "A"), fixture.replace("dv2.1.", "dv2.2.")]) {
      await expect(vault.open(scope, invalid)).rejects.toThrow();
    }
  });

  it("bounds records before encryption and parsing", async () => {
    const vault = openRecoveryVault(phrase);
    await expect(vault.seal(scope, new Uint8Array(1024 * 1024 + 1))).rejects.toThrow();
    await expect(vault.open(scope, "dv2.1." + "00".repeat(1024 * 1024 + 61))).rejects.toThrow();
    for (const record of ["", "\udfff", "é".repeat(513)]) {
      await expect(vault.seal({ ...scope, record }, data)).rejects.toThrow();
    }
  });

  it("prevents further use and release of pending results after close", async () => {
    const vault = openRecoveryVault(phrase);
    const pending = [vault.open(scope, fixture), vault.seal(scope, data)];
    vault.close();
    vault.close();
    await Promise.all([...pending, vault.seal(scope, data), vault.open(scope, fixture)].map(
      operation => expect(operation).rejects.toThrow("closed"),
    ));
  });
});
