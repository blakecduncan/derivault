// Browser entry point. Keep the secret seed functions and native signer private.
export { generateRecoveryPhrase, openRecoveryVault } from "./vault.js";
export type { RecordScope, RecoveryVault } from "./vault.js";
