import { useEffect, useMemo, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { BreakRegistryAbi, CutawayFactoryAbi } from "@cutaway/sdk/abi";
import { Link } from "../router";
import { pub } from "../lib/chain";
import { useDeployment } from "../lib/deployment";
import { algorithmId } from "../lib/families";
import { fmtQor } from "../lib/format";
import { kGas, summary } from "../lib/summary";
import { createNets, type CanaryText, type NetsScene } from "./engine";
import "./hero.css";

const REPLAY_TEXT: CanaryText = {
  idle: ["ML-DSA-87 · lattice net", "QoreX main key · canary alive"],
  dead: ["ML-DSA-87 canary dead · same block", "every pin released in one frame"],
};

/** Reads the public ML-DSA-87 canary and the vault count once contracts exist. */
function useLiveHeroData() {
  const dep = useDeployment();
  const registry = dep.addr("BreakRegistry");
  const factory = dep.addr("CutawayFactory");
  const canary = useQuery({
    queryKey: ["hero-canary", registry],
    enabled: Boolean(registry),
    retry: 1,
    staleTime: 30_000,
    queryFn: async () => {
      const c = (await pub.readContract({
        address: registry!,
        abi: BreakRegistryAbi,
        functionName: "canary",
        args: [algorithmId("ML-DSA-87")],
      })) as { brokenAtBlock: bigint; bounty: bigint };
      return { brokenAt: BigInt(c.brokenAtBlock), bounty: BigInt(c.bounty) };
    },
  });
  const vaults = useQuery({
    queryKey: ["hero-vaults", factory],
    enabled: Boolean(factory),
    retry: 1,
    staleTime: 30_000,
    queryFn: async () => (await pub.readContract({ address: factory!, abi: CutawayFactoryAbi, functionName: "vaultCount" })) as bigint,
  });
  return { canary: canary.data, vaultCount: vaults.data };
}

export function NetsHero() {
  const heroRef = useRef<HTMLElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const copyRef = useRef<HTMLDivElement>(null);
  const lab = {
    canary: useRef<HTMLDivElement>(null),
    hash: useRef<HTMLDivElement>(null),
    cap: useRef<HTMLDivElement>(null),
    forge: useRef<HTMLDivElement>(null),
    thief: useRef<HTMLDivElement>(null),
    tip: useRef<HTMLDivElement>(null),
  };
  const scene = useRef<NetsScene | null>(null);
  const live = useLiveHeroData();

  const canaryText = useMemo<CanaryText>(() => {
    const c = live.canary;
    if (!c) return REPLAY_TEXT;
    if (c.brokenAt > 0n)
      return { idle: ["ML-DSA-87 · lattice net", `public canary dead since block ${c.brokenAt}`], dead: REPLAY_TEXT.dead };
    return {
      idle: ["ML-DSA-87 · lattice net", c.bounty > 0n ? `public canary alive · bounty ${fmtQor(c.bounty)} QOR` : "public canary alive on testnet"],
      dead: REPLAY_TEXT.dead,
    };
  }, [live.canary]);

  useEffect(() => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const s = createNets({
      hero: heroRef.current!,
      canvas: canvasRef.current!,
      copy: copyRef.current!,
      labels: {
        canary: lab.canary.current!,
        hash: lab.hash.current!,
        cap: lab.cap.current!,
        forge: lab.forge.current!,
        thief: lab.thief.current!,
        tip: lab.tip.current!,
      },
      reduce,
      canaryText: REPLAY_TEXT,
    });
    scene.current = s;
    return () => {
      s.destroy();
      scene.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    scene.current?.setCanaryText(canaryText);
  }, [canaryText]);

  return (
    <section className="hero" ref={heroRef} aria-labelledby="hero-title">
      <div className="hero-rules" aria-hidden="true" />
      <canvas
        ref={canvasRef}
        className="hero-canvas"
        role="img"
        aria-label="Drill replay. Coins rest on an ML-DSA-87 lattice net above two SLH-DSA hash nets. A stolen lattice key takes one day's limit and is refused for more. Then a forged signature proves the lattice broken: every pin releases, and the coins drop into the hash nets, none lost."
      />
      <div className="hero-vignette" aria-hidden="true" />
      <div className="hero-copy" ref={copyRef}>
        <h1 id="hero-title" className="rv d1">
          <span className="br">One family of math breaks.</span> <span className="br">Your money doesn&rsquo;t.</span>
        </h1>
        <p className="hero-sub rv d2">
          Every QoreChain account rests on module lattices alone. A Cutaway vault adds a reserve that relies only on hash
          functions, and switches to it the moment a lattice break is proven.
        </p>
        <div className="hero-ctas rv d3">
          <Link className="btn primary lg" to="/app/new">
            Create a vault
          </Link>
          <Link className="btn ghost lg" to="/drill">
            <i className="dot" aria-hidden="true" />
            Run the drill
          </Link>
        </div>
        <p className="hero-proof rv d4">
          <b>QoreChain testnet</b> · SLH-DSA-SHA2-128s verified in the EVM (~{kGas(summary.gas.slh128sEvmVerifyAvg)} gas) ·
          SHA2-256s on the Native lane
          {live.vaultCount !== undefined && (
            <>
              {" "}
              · <span className="num">{live.vaultCount.toString()}</span> vault{live.vaultCount === 1n ? "" : "s"}
            </>
          )}
        </p>
      </div>
      <div className="hero-labels fade" aria-hidden="true">
        <div className="lab" ref={lab.canary}>
          <b />
          <span />
        </div>
        <div className="lab r" ref={lab.hash}>
          <b className="acc">SLH-DSA-SHA2-128s · SHA2-256s</b>
          <span>reserve hash nets · paper phrase</span>
        </div>
        <div className="lab c cap" ref={lab.cap}>
          <b />
          <span />
        </div>
        <div className="lab" ref={lab.forge}>
          <b>Forged ML-DSA-87 signature</b>
        </div>
        <div className="lab r thief" ref={lab.thief}>
          <b />
          <span />
        </div>
      </div>
      <div className="hero-tip" ref={lab.tip} aria-hidden="true">
        Prove a break
      </div>
      <div className="hero-corner fade">
        <span className="chip live">
          <i />
          Drill replay
        </span>
        <span className="hint">Click the lattice net to prove a break</span>
      </div>
      <button
        className="hero-netbtn fade"
        type="button"
        onClick={() => scene.current?.prove()}
        aria-label="Prove a break on the lattice net (drill replay)"
      >
        Prove a break
      </button>
    </section>
  );
}
