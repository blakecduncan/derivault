// Draft interoperability experiment. All inputs are public fixtures.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { publicKeyToAddress } from "viem/accounts";
import { describe, expect, it } from "vitest";

function vectors(section: number) {
  return JSON.parse(readFileSync(new URL(`./fixtures/erc-8441/section-${section}.json`, import.meta.url), "utf8")).vectors;
}
const decapsulationKeys = JSON.parse(readFileSync(new URL("./fixtures/erc-8441/acvp-decapsulation.json", import.meta.url), "utf8"));
const s1 = vectors(1), s2 = vectors(2);
const bytes = (h: string) => Buffer.from(h, "hex");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const hash = (algorithm: string, domain: string, ...parts: string[]) =>
  createHash(algorithm).update(Buffer.concat([Buffer.from(domain, "ascii"), ...parts.map(bytes)])).digest("hex");
const offset = (ss: string) => hash("sha256", "pq-stealth/offset/v1", ss);
const tag = (ss: string) => hash("sha256", "pq-stealth/view-tag/v1", ss).slice(0, 2);
const combine = (...parts: string[]) => hash("sha3-256", "pq-stealth/hybrid-payment/v1", ...parts);
const ec = (sk: string, pk: string) => hex(secp256k1.getSharedSecret(bytes(sk), bytes(pk), true).slice(1));

describe("ERC-8441 scheme 3 draft vectors", () => {
  it("matches the separate offset and view-tag domains", () => {
    expect(offset(s1["V1-01"].given.ss)).toBe(s1["V1-01"].expect.offset);
    expect(tag(s1["V1-07"].given.ss)).toBe(s1["V1-07"].expect.view_tag);
  });
  it("derives the exact registered 1,250-byte meta-address from the 128-byte seed", () => {
    const v = s2["V3-09"], seed = bytes(v.given.keygen_seed);
    const spend = secp256k1.getPublicKey(seed.subarray(0,32)), view = secp256k1.getPublicKey(seed.subarray(32,64));
    const kem = ml_kem768.keygen(seed.subarray(64));
    expect(hex(Buffer.concat([spend, view, kem.publicKey]))).toBe(v.expect.meta_address);
  });
  it("independently encapsulates ML-KEM-768 and binds the ECDH x-coordinate and full transcript", () => {
    const v = s2["V3-06"], p = v.given.parts;
    const result = ml_kem768.encapsulate(bytes(p.ek), bytes(v.given.m));
    expect(hex(result.cipherText)).toBe(p.ct);
    expect(hex(result.sharedSecret)).toBe(p.ss_pq);
    expect(ec(v.given.esk, p.viewing_pk_ec)).toBe(p.ss_ec);
    expect(combine(p.ss_ec, p.ss_pq, p.epk, p.ct, p.viewing_pk_ec, p.ek)).toBe(v.expect.ss);
    const flip = s2["V3-07"];
    expect(combine(p.ss_ec, p.ss_pq, flip.given.epk_parity_flipped, p.ct, p.viewing_pk_ec, p.ek)).toBe(flip.expect.ss_b);
  });
  it.each(["V3-14", "V3-17"])("decapsulates and verifies the recipient decision in %s", id => {
    const { given: g, expect: result } = s2[id], announcement = g.announcement;
    const epk = announcement.ephemeralPubKey.slice(0,66), ct = announcement.ephemeralPubKey.slice(66);
    const ssPQ = hex(ml_kem768.decapsulate(bytes(ct), bytes(decapsulationKeys[g.acvp_decapsulation_tcId])));
    expect(ssPQ).toBe(result.ss_pq);
    const ss = combine(ec(g.viewing_ec, epk), ssPQ, epk, ct, g.viewing_pk_ec, g.ek);
    expect(ss).toBe(result.ss);
    expect(tag(ss)).toBe(result.view_tag ?? result.derived_view_tag);
    const point = secp256k1.ProjectivePoint.fromHex(g.spending_pk).add(secp256k1.ProjectivePoint.BASE.multiply(BigInt("0x"+offset(ss))));
    const address = publicKeyToAddress(`0x${point.toHex(false)}`).slice(2).toLowerCase();
    if (id === "V3-17") {
      expect(address).toBe(g.stealthAddress_honest);
      expect(address).not.toBe(g.stealthAddress_lie);
    } else {
      expect(tag(ss)).not.toBe(announcement.metadata.slice(0,2));
    }
  });
});
