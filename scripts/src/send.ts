/** Sends test QOR to an address: tsx src/send.ts <qor1...> <QOR>. FROM=RELAYER|OWNER_DEMO picks another sender (default DEPLOYER). */
import { accountFromMnemonic, sendNative, txUrl } from "@cutaway/sdk/qore";

const [to, qor] = process.argv.slice(2);
const from = await accountFromMnemonic(process.env[`${process.env.FROM ?? "DEPLOYER"}_MNEMONIC`] ?? "");
const amount = String(Math.round(Number(qor) * 1e6));
const r = await sendNative(from, [{ typeUrl: "/cosmos.bank.v1beta1.MsgSend", value: { fromAddress: from.cosmos, toAddress: to, amount: [{ denom: "uqor", amount }] } }], { gas: 300_000 });
console.log(`${qor} QOR -> ${to}: ${txUrl(r.hash)}`);
