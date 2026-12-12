import { DatabaseSync } from "node:sqlite";
import type { Hex } from "viem";

// ethereum/lean-sphincs: standard profile (b=10). Repeats and failures count.
export const STANDARD_REQUEST_LIMIT = 340_000;

export interface Budget {
  /** Only for a newly generated, never-used key. Never enroll a restored key. */
  enroll(keyId: Hex): void;
  used(keyId: Hex): number;
  reserve(keyId: Hex): void;
  close(): void;
}

function idBytes(keyId: Hex) {
  if (typeof keyId !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(keyId)) {
    throw new Error("Expected a 32-byte signing key ID");
  }
  return Buffer.from(keyId.slice(2), "hex");
}

/**
 * One authoritative local SQLite file per signing environment. All processes
 * holding a key must share this file. SQLite cannot detect a backup rollback,
 * a copied signer on another device or a caller re-enrolling in an empty DB.
 * Refuse signing if continuity of the counter is in doubt.
 */
export function openBudget(path: string, limit = STANDARD_REQUEST_LIMIT): Budget {
  if (!Number.isInteger(limit) || limit < 1 || limit > STANDARD_REQUEST_LIMIT) {
    throw new RangeError("Invalid leanSPHINCS request limit");
  }
  if (!path || path === ":memory:" || /^file:/i.test(path)) {
    throw new Error("A persistent local signing budget path is required");
  }

  const db = new DatabaseSync(path);
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = EXTRA;
      CREATE TABLE IF NOT EXISTS lean_sphincs_b10 (
        key_id BLOB PRIMARY KEY CHECK (length(key_id) = 32),
        ceiling INTEGER NOT NULL CHECK (ceiling BETWEEN 1 AND ${STANDARD_REQUEST_LIMIT}),
        requests INTEGER NOT NULL DEFAULT 0 CHECK (requests BETWEEN 0 AND ceiling)
      ) STRICT;
    `);
    const add = db.prepare("INSERT INTO lean_sphincs_b10 (key_id, ceiling) VALUES (?, ?)");
    const read = db.prepare("SELECT requests FROM lean_sphincs_b10 WHERE key_id = ?");
    // A single conditional UPDATE commits before the native signer is called.
    // A crash between reservation and signing consumes a request. Never refund.
    const take = db.prepare(`
      UPDATE lean_sphincs_b10 SET requests = requests + 1
      WHERE key_id = ? AND requests < ceiling AND requests < ?
    `);

    function used(keyId: Hex): number {
      const count = read.get(idBytes(keyId))?.requests;
      if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0 || count > STANDARD_REQUEST_LIMIT) {
        throw new Error("Missing or invalid signing counter");
      }
      return count;
    }

    return {
      enroll(keyId) {
        add.run(idBytes(keyId), limit);
      },
      used,
      reserve(keyId) {
        if (take.run(idBytes(keyId), limit).changes !== 1) {
          used(keyId); // Distinguish a missing counter from a spent budget.
          throw new Error("leanSPHINCS signing budget exhausted");
        }
      },
      close() {
        db.close();
      },
    };
  } catch (error) {
    db.close();
    throw error;
  }
}
