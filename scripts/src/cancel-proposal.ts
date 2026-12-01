/** Cancels a governance proposal the deployer submitted (gov v1 MsgCancelProposal). */
import { MsgCancelProposal } from "cosmjs-types/cosmos/gov/v1/tx";
import { accountFromMnemonic, sendNative, txUrl } from "@cutaway/sdk/qore";

const id = BigInt(process.argv[2]);
const proposer = await accountFromMnemonic(process.env.DEPLOYER_MNEMONIC ?? "");
const msg = { typeUrl: "/cosmos.gov.v1.MsgCancelProposal", value: MsgCancelProposal.fromPartial({ proposalId: id, proposer: proposer.cosmos }) };
const r = await sendNative(proposer, [msg], { gas: 6_000_000, extraTypes: [["/cosmos.gov.v1.MsgCancelProposal", MsgCancelProposal as any]] });
console.log(`cancelled ${id}: ${txUrl(r.hash)}`);
