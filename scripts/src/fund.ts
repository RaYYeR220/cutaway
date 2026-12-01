/** Sends test QOR from the deployer: tsx src/fund.ts <ROLE> <QOR> [<ROLE> <QOR> ...] */
import { accountFromMnemonic, sendNative, txUrl } from "@cutaway/sdk/qore";

const from = await accountFromMnemonic(process.env.DEPLOYER_MNEMONIC ?? "");
const args = process.argv.slice(2);
const msgs = [];
for (let i = 0; i < args.length; i += 2) {
  const to = await accountFromMnemonic(process.env[`${args[i]}_MNEMONIC`] ?? "");
  const uqor = BigInt(Math.round(Number(args[i + 1]) * 1e6));
  msgs.push({ typeUrl: "/cosmos.bank.v1beta1.MsgSend", value: { fromAddress: from.cosmos, toAddress: to.cosmos, amount: [{ denom: "uqor", amount: uqor.toString() }] } });
  console.log(`${args[i]} ${to.cosmos} +${args[i + 1]} QOR`);
}
const r = await sendNative(from, msgs, { gas: 400_000 });
console.log(txUrl(r.hash));
