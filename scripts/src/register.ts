/** Registers the ML-DSA-87 key (with proof of possession) for the accounts named on the command line. */
import { accountFromMnemonic, ensurePqcKey, pqcStatus, txUrl } from "@cutaway/sdk/qore";

for (const role of process.argv.slice(2)) {
  const acc = await accountFromMnemonic(process.env[`${role}_MNEMONIC`] ?? "");
  const r = await ensurePqcKey(acc);
  const st = await pqcStatus(acc.cosmos);
  console.log(`${role} ${acc.cosmos}: ${r === "already-registered" ? r : txUrl(r.hash)} · proven=${st.possessionProven}`);
}
