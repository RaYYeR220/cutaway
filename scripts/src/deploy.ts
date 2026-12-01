/**
 * Deploys Cutaway to the QoreChain testnet (diana):
 * signature families, the public BreakRegistry with nothing-up-my-sleeve canaries, and the factory.
 *
 * Usage: tsx --env-file=<secrets> src/deploy.ts
 * The deployer needs test QOR, a registered ML-DSA-87 key (done here if missing) and an unscoped
 * EVM window (opened here), because a window scoped to targets refuses contract creation.
 */
import { toHex } from "viem";
import { accountFromMnemonic, balanceUqor, ensurePqcKey, evmWindow, openWindow, txUrl } from "@cutaway/sdk/qore";
import { canaryKey, canaryOrigin } from "@cutaway/sdk/keys";
import { deploy, readDeployments, walletFor, writeDeployments } from "./chain.ts";
import { verifierAddress } from "./verifier.ts";

const QDAY_RECEIPTS = "qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8";

async function main(): Promise<void> {
  const deployer = await accountFromMnemonic(process.env.DEPLOYER_MNEMONIC ?? "");
  console.log(`deployer ${deployer.cosmos} / ${deployer.evm}, ${(await balanceUqor(deployer.cosmos)) / 1_000_000n} QOR`);

  const reg = await ensurePqcKey(deployer);
  console.log(`ML-DSA-87 key: ${reg === "already-registered" ? reg : txUrl(reg.hash)}`);

  const w = await evmWindow(deployer.cosmos);
  if (!w.live || w.remainingTxs < 12n || w.allowedTargets.length) {
    const r = await openWindow(deployer, { blocks: 3600, maxTxs: 40, maxValueUqor: 60_000_000n });
    console.log(`deploy window opened: ${txUrl(r.hash)}`);
    await new Promise((res) => setTimeout(res, 3000));
  }

  const wallet = walletFor(deployer);
  const verifier = verifierAddress();
  const d = readDeployments();
  d.network = { chainId: "qorechain-diana", evmChainId: 9800 };
  d.deployer = deployer.evm;
  d.nativeVerifier = verifier;
  d.contracts = {}; // a fresh deployment every run
  const c = d.contracts;
  const put = (k: string, v: { address: string; tx: string; gasUsed: bigint; block: bigint }) => {
    c[k] = { address: v.address, tx: v.tx, gasUsed: v.gasUsed.toString(), block: v.block.toString() };
    writeDeployments(d);
  };

  console.log("families");
  put("MlDsa87Family", await deploy(wallet, "MlDsa87Family.sol"));
  put("MlDsa87AccountFamily", await deploy(wallet, "MlDsa87AccountFamily.sol", ["qorechain-diana"]));
  put("Secp256k1Family", await deploy(wallet, "Secp256k1Family.sol"));
  put("SlhDsaSha2_128sFamily", await deploy(wallet, "SlhDsaSha2_128sFamily.sol"));
  put(
    "SlhDsaSha2_256sNativeFamily",
    await deploy(wallet, "SlhDsaNativeFamily.sol", [verifier, "sha2-256s", "SLH-DSA-SHA2-256s", 64n, 29792n]),
  );

  console.log("public break registry");
  const spec = (family: string, alg: Parameters<typeof canaryKey>[0]) => ({
    family: c[family].address,
    key: toHex(canaryKey(alg)),
    keyOrigin: canaryOrigin(alg),
  });
  put(
    "BreakRegistry",
    await deploy(wallet, "BreakRegistry.sol", [
      [
        spec("MlDsa87Family", "ML-DSA-87"),
        spec("SlhDsaSha2_128sFamily", "SLH-DSA-SHA2-128s"),
        spec("SlhDsaSha2_256sNativeFamily", "SLH-DSA-SHA2-256s"),
        spec("Secp256k1Family", "ECDSA-secp256k1"),
      ],
      false,
      QDAY_RECEIPTS,
    ]),
  );

  console.log("factory, drill kit, router");
  // Vaults may only use these families: the owner's QoreX account key and the two hash reserves.
  const allowed = [c.MlDsa87AccountFamily.address, c.SlhDsaSha2_256sNativeFamily.address, c.SlhDsaSha2_128sFamily.address];
  put("CutawayFactory", await deploy(wallet, "CutawayFactory.sol", [c.BreakRegistry.address, allowed]));
  put("DrillKit", await deploy(wallet, "DrillKit.sol", [c.CutawayFactory.address, QDAY_RECEIPTS]));
  put("CutawayRouter", await deploy(wallet, "CutawayRouter.sol", [c.CutawayFactory.address, c.DrillKit.address]));
  console.log("done -> deployments/diana.json");
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.stack : err);
  process.exitCode = 1;
});
