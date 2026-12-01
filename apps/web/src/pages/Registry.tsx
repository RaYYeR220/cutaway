import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { bytesToHex, hexToString, type Hex } from "viem";
import { BreakRegistryAbi } from "@cutaway/sdk/abi";
import { canaryKey, canaryOrigin, type CanaryAlgorithm } from "@cutaway/sdk/keys";
import { Code } from "../components/Code";
import { Addr, CopyButton, Notice } from "../components/ui";
import { EVM_CHAIN_ID, isEvmAddress, pub, ZERO_ADDRESS } from "../lib/chain";
import { useDeployment } from "../lib/deployment";
import { ALGORITHMS, ALG_BY_ID, algorithmId, type AlgorithmInfo } from "../lib/families";
import { fmtInt, fmtQor, short } from "../lib/format";
import { DOCS } from "../lib/links";
import "./registry.css";

interface OnChainCanary {
  family: Hex;
  key: Hex;
  label: string;
  assumption: string;
  keyOrigin: string;
  brokenAtBlock: bigint;
  brokenAtTime: bigint;
  claimant: Hex;
  proofHash: Hex;
  bounty: bigint;
  mirrored: boolean;
}

/** The label each family reports on chain (family.name()). */
const ON_CHAIN_LABEL: Record<CanaryAlgorithm, string> = {
  "ML-DSA-87": "ML-DSA-87",
  "SLH-DSA-SHA2-128s": "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-256s": "SLH-DSA-SHA2-256s",
  "ECDSA-secp256k1": "ECDSA secp256k1",
};

function useRegistry(address?: Hex) {
  return useQuery({
    queryKey: ["registry", address],
    enabled: Boolean(address),
    retry: 1,
    refetchInterval: 15_000,
    queryFn: async () => {
      const [algs, isDrill, block] = await Promise.all([
        pub.readContract({ address: address!, abi: BreakRegistryAbi, functionName: "algorithms" }) as Promise<Hex[]>,
        pub.readContract({ address: address!, abi: BreakRegistryAbi, functionName: "isDrill" }) as Promise<boolean>,
        pub.getBlockNumber(),
      ]);
      const canaries = await Promise.all(
        algs.map((a) => pub.readContract({ address: address!, abi: BreakRegistryAbi, functionName: "canary", args: [a] }) as Promise<OnChainCanary>),
      );
      return { algs, canaries, isDrill, block };
    },
  });
}

export default function Registry() {
  const dep = useDeployment();
  const registry = dep.addr("BreakRegistry");
  const q = useRegistry(registry);

  // keys computed in this page from the published phrases
  const local = useMemo(
    () =>
      Object.fromEntries(ALGORITHMS.map((a) => [a.alg, bytesToHex(canaryKey(a.alg))])) as Record<CanaryAlgorithm, Hex>,
    [],
  );

  const tiles = ALGORITHMS.map((info) => {
    const id = algorithmId(info.alg);
    const i = q.data?.algs.findIndex((a) => a.toLowerCase() === id.toLowerCase()) ?? -1;
    return { info, id, onchain: i >= 0 ? q.data!.canaries[i] : undefined };
  });
  // any algorithm on chain we do not know about still gets a tile
  const extra = (q.data?.algs ?? []).filter((a) => !ALG_BY_ID[a]);

  const state: "undeployed" | "loading" | "error" | "live" = !registry ? "undeployed" : q.isLoading ? "loading" : q.error ? "error" : "live";
  const alive = q.data?.canaries.filter((c) => c.brokenAtBlock === 0n).length;

  return (
    <div className="page rg">
      <div className="container">
        <header className="rg-head">
          <div>
            <h1>Break Registry</h1>
            <p className="lede">
              One public canary key per algorithm, expanded from a published phrase so nobody holds its secret. A valid signature for one
              is a forgery: it kills that canary for good, pays its bounty, and every vault reading this registry stops counting the
              algorithm in the same block.
            </p>
          </div>
          <div className="rg-head-side">
            {state === "live" && (
              <>
                <span className="chip live">
                  <i />
                  {alive} of {q.data!.canaries.length} canaries alive · block {fmtInt(q.data!.block)}
                </span>
                <span className="rg-reg">
                  {q.data!.isDrill ? "drill registry" : "public registry"} <Addr value={registry!} />
                </span>
              </>
            )}
            {state === "loading" && (
              <span className="chip wait">
                <i />
                Reading the registry
              </span>
            )}
            {state === "undeployed" && (
              <span className="chip cut">
                <i />
                {dep.relayer === "checking" ? "Looking for the deployment" : "Not deployed yet"}
              </span>
            )}
            {state === "error" && (
              <span className="chip bad">
                <i />
                RPC did not answer
              </span>
            )}
            <a className="tlink rg-src" href={DOCS.registry} target="_blank" rel="noreferrer">
              BreakRegistry.sol
            </a>
          </div>
        </header>

        {state === "undeployed" && dep.relayer !== "checking" && (
          <Notice>
            <b>The public registry is not deployed yet.</b> The canary keys below are computed in this page from their published phrases;
            once the registry is on QoreChain testnet, each tile also reads its state, bounty and key from chain and checks they match.
          </Notice>
        )}
        {state === "error" && (
          <Notice tone="err">
            <b>Could not read the registry.</b> {(q.error as Error).message.split("\n")[0]}
          </Notice>
        )}

        <section className="rg-tiles" aria-label="Canaries">
          {tiles.map((t) => (
            <CanaryTile key={t.info.alg} info={t.info} local={local[t.info.alg]} onchain={t.onchain} deployed={state === "live"} />
          ))}
          {extra.map((a) => (
            <article key={a} className="rg-tile">
              <p className="hint">Unknown algorithm {short(a, 10, 8)}</p>
            </article>
          ))}
        </section>

        <ClaimMessage registry={state === "live" ? registry : undefined} />

        <section className="rg-verify" aria-labelledby="verify-title">
          <header>
            <h2 id="verify-title">Verify a key yourself</h2>
            <p className="ld-lede">
              The page already did this above. The same check in a few lines, with the SDK and any RPC client:
            </p>
          </header>
          <Code
            lang="ts"
            file="verify-canary.ts"
            note="@cutaway/sdk + viem"
            code={`
import { canaryKey } from "@cutaway/sdk/keys";
import { BreakRegistryAbi } from "@cutaway/sdk/abi";
import { bytesToHex, createPublicClient, http, keccak256, toHex } from "viem";

const client = createPublicClient({ transport: http("https://evm-testnet.qore.host") });
const registry = "${registry ?? "0x… (BreakRegistry address)"}";

const onChain = await client.readContract({
  address: registry,
  abi: BreakRegistryAbi,
  functionName: "canary",
  args: [keccak256(toHex("ML-DSA-87"))],
});

// SHAKE-256 of "Cutaway canary v1 | ML-DSA-87", ${fmtInt(local["ML-DSA-87"].length / 2 - 1)} bytes
console.log(onChain.key === bytesToHex(canaryKey("ML-DSA-87"))); // true
`}
          />
        </section>
      </div>
    </div>
  );
}

function CanaryTile({ info, local, onchain, deployed }: { info: AlgorithmInfo; local: Hex; onchain?: OnChainCanary; deployed: boolean }) {
  const dead = onchain ? onchain.brokenAtBlock > 0n : false;
  const keyBytes = (local.length - 2) / 2;
  const match = onchain ? onchain.key.toLowerCase() === local.toLowerCase() : undefined;
  return (
    <article className={`rg-tile${dead ? " dead" : ""}`} aria-label={`${info.alg} canary`}>
      <header>
        <span className={`rg-dot ${info.family}${dead ? " dead" : ""}${onchain ? " live" : ""}`} aria-hidden="true" />
        <div>
          <h3>{onchain?.label ?? ON_CHAIN_LABEL[info.alg]}</h3>
          <p>
            {info.standard} · rests on {onchain?.assumption ?? info.family}
          </p>
        </div>
        {onchain ? (
          dead ? (
            <span className="chip cut">
              <i />
              Dead since block {fmtInt(onchain.brokenAtBlock)}
            </span>
          ) : (
            <span className="chip live">
              <i />
              Alive
            </span>
          )
        ) : (
          <span className="chip">
            <i />
            {deployed ? "Not in this registry" : "Not deployed"}
          </span>
        )}
      </header>

      <dl className="rg-facts">
        <div>
          <dt>Bounty</dt>
          <dd className="num">{onchain ? (dead ? "paid" : `${fmtQor(onchain.bounty)} QOR`) : "—"}</dd>
        </div>
        <div>
          <dt>Key</dt>
          <dd className="num">
            {fmtInt(keyBytes)} bytes{info.alg === "ECDSA-secp256k1" ? " (address)" : ""}
          </dd>
        </div>
        <div>
          <dt>Checked by</dt>
          <dd>{info.where}</dd>
        </div>
      </dl>

      <div className="rg-origin">
        <span>Key origin</span>
        <code>{onchain?.keyOrigin || canaryOrigin(info.alg)}</code>
      </div>

      <div className={`rg-match ${match === undefined ? "" : match ? "ok" : "bad"}`}>
        <span className="rg-match-ic" aria-hidden="true">
          {match === undefined ? "" : match ? "✓" : "✕"}
        </span>
        <div>
          <span>
            {match === undefined
              ? "Computed in this page"
              : match
                ? "Computed in this page, equals the on-chain bytes"
                : "Computed in this page, differs from the on-chain bytes"}
          </span>
          <span className="addr">
            <code title={local}>{short(local, 14, 10)}</code>
            <CopyButton text={local} label={`Copy the ${info.alg} canary key`} />
          </span>
        </div>
      </div>

      {dead && onchain && (
        <dl className="rg-dead">
          <div>
            <dt>Claimant</dt>
            <dd>
              <Addr value={onchain.claimant} />
            </dd>
          </div>
          <div>
            <dt>Proof hash</dt>
            <dd className="mono">{short(onchain.proofHash, 10, 8)}</dd>
          </div>
        </dl>
      )}
    </article>
  );
}

function ClaimMessage({ registry }: { registry?: Hex }) {
  const [alg, setAlg] = useState<CanaryAlgorithm>("ML-DSA-87");
  const [claimant, setClaimant] = useState("");
  const valid = isEvmAddress(claimant);
  const who = (valid ? claimant : ZERO_ADDRESS).toLowerCase() as Hex;

  const onchain = useQuery({
    queryKey: ["claim-message", registry, alg, who],
    enabled: Boolean(registry),
    retry: 1,
    queryFn: async () => {
      const raw = (await pub.readContract({
        address: registry!,
        abi: BreakRegistryAbi,
        functionName: "claimMessage",
        args: [algorithmId(alg), who],
      })) as Hex;
      return hexToString(raw);
    },
  });

  const preview = `Cutaway proof of break\nalgorithm: ${ON_CHAIN_LABEL[alg]}\nregistry: ${registry?.toLowerCase() ?? "<registry address>"}\nchain: ${EVM_CHAIN_ID}\nclaimant: ${who}`;
  const text = onchain.data ?? preview;
  const fromChain = Boolean(onchain.data);

  return (
    <section className="rg-claim" aria-labelledby="claim-title">
      <header>
        <h2 id="claim-title">The exact message a forger signs</h2>
        <p className="ld-lede">
          It names the claimant, so a proof copied from the mempool cannot redirect the bounty. Submit the signature with{" "}
          <code>claim(algorithm, claimant, proof)</code>.
        </p>
      </header>
      <div className="rg-claim-grid">
        <div className="rg-claim-form">
          <div className="field">
            <span id="alg-label">Algorithm</span>
            <div className="seg" role="group" aria-labelledby="alg-label">
              {ALGORITHMS.map((a) => (
                <button key={a.alg} type="button" aria-pressed={alg === a.alg} onClick={() => setAlg(a.alg)}>
                  {a.alg.replace("SLH-DSA-SHA2-", "SLH ").replace("ECDSA-", "")}
                </button>
              ))}
            </div>
          </div>
          <label className="field">
            <span>Claimant (the address that receives the bounty)</span>
            <input
              className="input mono"
              placeholder="0x…"
              value={claimant}
              onChange={(e) => setClaimant(e.target.value.trim())}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={claimant !== "" && !valid}
            />
          </label>
          {claimant !== "" && !valid && <p className="hint bad">Not a 20-byte 0x address yet.</p>}
          <p className="hint">
            {fromChain
              ? "Read from the registry with eth_call, byte for byte."
              : registry
                ? "Reading from the registry…"
                : "Preview in the registry's format; it is read from chain once the registry is deployed."}
          </p>
        </div>
        <figure className="code rg-msg">
          <figcaption className="code-head">
            <span className="file">claimMessage({ON_CHAIN_LABEL[alg]})</span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
              <span className={`chip ${fromChain ? "good" : ""}`}>
                <i />
                {fromChain ? "from chain" : "preview"}
              </span>
              <CopyButton text={text} label="Copy the message" />
            </span>
          </figcaption>
          <pre tabIndex={0}>
            <code>{text}</code>
          </pre>
        </figure>
      </div>
    </section>
  );
}
