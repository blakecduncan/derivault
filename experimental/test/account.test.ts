import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak256, zeroAddress, zeroHash, type Hex } from "viem";
import { expect, it, onTestFinished } from "vitest";
import * as browser from "../src/index.js";
import {
  accountDomain, changeDigest, openHolder, paymentDigest, verifyClaim,
  type AccountScope, type Authority, type DeviceState,
} from "../src/node.js";

const base: AccountScope = {
  origin: "https://example.org",
  chainId: 31337n,
  account: "0x1111111111111111111111111111111111111111",
  index: 0,
};
const key = (hex: Hex) => keccak256(hex);
const scope: Authority = { ...base, recovery: key("0x01") };
const initial: DeviceState = { active: zeroHash, epoch: 0n };
const pay = {
  to: "0x2222222222222222222222222222222222222222",
  value: 1n, nonce: 0n, active: key("0x02"), epoch: 1n,
} as const;
const randomPrf = () => crypto.getRandomValues(new Uint8Array(32));

function holderFile() {
  const path = mkdtempSync(join(tmpdir(), "dv2-account-"));
  onTestFinished(() => rmSync(path, { recursive: true, force: true }));
  return join(path, "counter.sqlite");
}

it("keeps seeds, counters and native signing off the browser entry", () => {
  expect(Object.keys(browser).sort()).toEqual(["generateRecoveryPhrase", "openRecoveryVault"]);
});

it("binds transitions to the exact previous state, application, chain, role and destination", () => {
  const next = key("0xaa");
  const digest = changeDigest(scope, pay, next, "recover");
  for (const patch of [
    { index: 1 }, { origin: "https://different.example" }, { recovery: key("0xbb") },
    { chainId: 1n }, { account: pay.to },
  ]) {
    expect(changeDigest({ ...scope, ...patch }, pay, next, "recover")).not.toBe(digest);
  }
  expect(changeDigest(scope, pay, next, "accept")).not.toBe(digest);
  expect(changeDigest(scope, pay, zeroHash, "recover")).not.toBe(digest);
  expect(changeDigest(scope, { ...pay, epoch: 2n }, next, "recover")).not.toBe(digest);
  expect(changeDigest(scope, { ...pay, active: key("0x99") }, next, "recover")).not.toBe(digest);
  expect(() => changeDigest(scope, pay, scope.recovery, "recover")).toThrow();
  expect(() => changeDigest(scope, pay, pay.active, "recover")).toThrow();
  expect(() => changeDigest(scope, initial, zeroHash, "recover")).not.toThrow();
  expect(() => changeDigest(scope, { ...initial, epoch: 1n }, zeroHash, "recover")).toThrow();
  for (const patch of [{ value: 2n }, { to: base.account }, { nonce: 1n }, { active: next }, { epoch: 2n }]) {
    expect(paymentDigest(scope, { ...pay, ...patch })).not.toBe(paymentDigest(scope, pay));
  }
});

it("rejects ambiguous origins, invalid fields and accidental empty destinations", () => {
  for (const origin of ["http://example.org", "https://example.org/", "https://EXAMPLE.ORG", "https://a@b"]) {
    expect(() => accountDomain({ ...scope, origin })).toThrow();
  }
  expect(() => accountDomain({ ...scope, account: zeroAddress })).toThrow();
  expect(() => accountDomain({ ...scope, chainId: 0n })).toThrow();
  expect(() => accountDomain({ ...scope, index: 2 ** 32 })).toThrow();
  expect(() => paymentDigest(scope, { ...pay, value: 1n << 256n })).toThrow();
  expect(() => paymentDigest(scope, { ...pay, to: zeroAddress })).toThrow();
  expect(() => paymentDigest(scope, { ...pay, nonce: -1n })).toThrow();
});

it("restores records independently but refuses to restore signing without known counters", async () => {
  const db = holderFile();
  const holder = openHolder(db);
  const { phrase, authority } = await holder.createRecovery(base);
  const prf = randomPrf();
  const device = await holder.createDevice(authority, prf);
  const record = { app: base.origin, account: 0, record: "receipt/1" };
  const first = browser.openRecoveryVault(phrase);
  const message = crypto.getRandomValues(new Uint8Array(32));
  const backup = await first.seal(record, message);
  first.close();
  holder.close();

  const clean = openHolder(holderFile());
  const restored = browser.openRecoveryVault(phrase);
  try {
    expect(await restored.open(record, backup)).toEqual(message);
    await expect(clean.restoreRecovery(authority, phrase)).rejects.toThrow(/counter/);
    await expect(clean.unlockDevice(authority, prf, device)).rejects.toThrow(/counter/);
  } finally {
    restored.close();
    clean.close();
  }

  const reopened = openHolder(db);
  try {
    await expect(reopened.restoreRecovery(authority, browser.generateRecoveryPhrase())).rejects.toThrow(/identity/);
    const admin = await reopened.restoreRecovery(authority, phrase);
    expect(() => admin.revoke({ epoch: 1n, active: device.keyId })).toThrow(/predates/);
    expect(reopened.requests(admin.keyId)).toBe(0);
    const consent = await admin.replace(initial, device.keyId);
    expect(verifyClaim(authority.recovery, changeDigest(authority, initial, device.keyId, "recover"), consent)).toBe(true);
    expect(reopened.requests(authority.recovery)).toBe(1);
  } finally { reopened.close(); }
});

it("never deterministically recreates a lost device or confuses a key with recovery authority", async () => {
  const holder = openHolder(holderFile());
  try {
    const { authority } = await holder.createRecovery(base);
    const prf = randomPrf();
    await expect(holder.createDevice(authority, new Uint8Array(31))).rejects.toThrow();
    const a = await holder.createDevice(authority, prf);
    const b = await holder.createDevice(authority, prf);
    expect(new Set([a.keyId, b.keyId, authority.recovery]).size).toBe(3);
    await expect(holder.unlockDevice(authority, randomPrf(), a)).rejects.toThrow();
    await expect(holder.unlockDevice({ ...authority, chainId: 1n }, prf, a)).rejects.toThrow();
    await expect(holder.unlockDevice(authority, prf, { ...a, keyId: b.keyId })).rejects.toThrow();
    const device = await holder.unlockDevice(authority, prf, a);
    expect(() => device.pay(pay)).toThrow(/not active/);
    expect(() => device.signTransferFrame(pay)).toThrow(/not active/);
    expect(holder.requests(device.keyId)).toBe(0);
    const acceptance = await device.accept(initial);
    expect(verifyClaim(device.keyId, changeDigest(authority, initial, a.keyId, "accept"), acceptance)).toBe(true);
    expect(verifyClaim(authority.recovery, changeDigest(authority, initial, a.keyId, "recover"), acceptance)).toBe(false);
    const payment = { ...pay, active: a.keyId };
    expect(verifyClaim(a.keyId, paymentDigest(authority, payment), await device.pay(payment))).toBe(true);
    expect(holder.requests(device.keyId)).toBe(2);
  } finally { holder.close(); }
});
