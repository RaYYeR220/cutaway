import { type ReactNode } from "react";
import { Code } from "../components/Code";
import { NetsHero } from "../hero/NetsHero";
import { DOCS, SOURCES } from "../lib/links";
import { kGas, summary, thousands } from "../lib/summary";
import { Link, useInitialHash } from "../router";
import { CutDiagram, HoldDiagram, ProveDiagram, Purse } from "./landing/Diagrams";
import "./landing.css";

const s = summary;

function Section({ id, title, lede, children, wide = false }: { id: string; title: ReactNode; lede?: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <section id={id} className={`ld-section${wide ? " wide" : ""}`} aria-labelledby={`${id}-title`}>
      <div className="container ld-grid">
        <header className="ld-head">
          <h2 id={`${id}-title`}>{title}</h2>
          {lede && <p className="ld-lede">{lede}</p>}
        </header>
        <div className="ld-body">{children}</div>
      </div>
    </section>
  );
}

function Src({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a className="ld-src ext" href={href} target="_blank" rel="noreferrer">
      {children}
    </a>
  );
}

const SOLIDITY = `
import {ISignatureFamily} from "./interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";

/// Trusts a key only while its algorithm's public canary lives.
contract GuardedRelease {
    IBreakRegistry public immutable registry;
    ISignatureFamily public immutable family; // e.g. SlhDsaSha2_128sFamily
    bytes public key;

    constructor(IBreakRegistry r, ISignatureFamily f, bytes memory k) {
        registry = r;
        family = f;
        key = k;
    }

    function authorised(bytes calldata message, bytes calldata sig)
        public
        returns (bool)
    {
        // a proven break turns this key off in the same block, for every reader
        if (registry.isBroken(family.algorithm())) return false;
        return family.verify(key, message, sig);
    }
}
`;

const SDK = `
import {
  newReservePhrase,
  reserveKeysFromPhrase,
  signReserve,
  canaryKey,
} from "@cutaway/sdk/keys";

const phrase = newReservePhrase();          // 24 words, written on paper
const keys = reserveKeysFromPhrase(phrase); // SLH-DSA-SHA2-128s and SHA2-256s

// sign the exact text the vault shows (CutawayVault.withdrawMessage)
const bytes = new TextEncoder().encode(message);
const sig = signReserve(keys, "slh128s", bytes);

// anyone can rebuild a canary key and compare it with the registry
// (${thousands(s.sizes.mlDsa87PublicKey)} bytes of SHAKE-256 output)
const canary = canaryKey("ML-DSA-87");
`;

export default function Landing() {
  useInitialHash();
  return (
    <>
      <NetsHero />

      <Section id="why" title="Why now" lede="One chain, one family of math, and fresh doubt about that family.">
        <ol className="ld-facts">
          <li>
            <span className="ld-when">30 Nov 2026</span>
            <p>
              The CIRG says new results &ldquo;lower our long-term confidence in structured lattices&rdquo;, the math under <span className="nw">ML-KEM</span> and{" "}
              <span className="nw">ML-DSA</span>, and advises hybrids and <span className="nw">crypto-agile</span> systems.
            </p>
            <Src href={SOURCES.cirg}>cirg.org/statements/1</Src>
          </li>
          <li>
            <span className="ld-when">Today</span>
            <p>
              QoreChain&rsquo;s signature registry holds one algorithm, <span className="nw">ML-DSA-87</span>. Its emergency switch,{" "}
              <code>MsgDisableAlgorithm</code>, has no second algorithm to switch to.
            </p>
            <Src href={SOURCES.qorePqc}>docs.qorechain.io</Src>
          </li>
          <li>
            <span className="ld-when">2030 · 2035</span>
            <p>NIST IR 8547 deprecates ECDSA after 2030 and disallows it after 2035. Classical keys already have an end date.</p>
            <Src href={SOURCES.nistIr8547}>NIST IR 8547</Src>
          </li>
        </ol>
      </Section>

      <section id="how" className="ld-section" aria-labelledby="how-title">
        <div className="container">
          <header className="ld-head ld-head-wide">
            <h2 id="how-title">Hold. Prove. Cut away.</h2>
            <p className="ld-lede">
              A vault answers to keys from two families of math. A public canary tells every vault, in the same block, when one family
              falls.
            </p>
          </header>
          <ol className="ld-verbs">
            <li>
              <div className="ld-dg">
                <HoldDiagram />
              </div>
              <h3>
                <span className="ld-step" aria-hidden="true">1</span>Hold
              </h3>
              <p>
                <b>Main</b> is your QoreX account key, ML-DSA-87. <b>Reserve</b> is two SLH-DSA keys from a 24-word phrase you keep on
                paper: SHA2-128s, checked inside the EVM, and SHA2-256s, checked on the Native lane through the atomic cross-VM bridge.
              </p>
            </li>
            <li>
              <div className="ld-dg">
                <ProveDiagram />
              </div>
              <h3>
                <span className="ld-step" aria-hidden="true">2</span>Prove
              </h3>
              <p>
                Each algorithm has a public canary key that nobody holds, expanded from a published phrase, with a bounty on it. A valid
                signature for a canary is a forgery, so it proves that algorithm broken.
              </p>
            </li>
            <li>
              <div className="ld-dg">
                <CutDiagram />
              </div>
              <h3>
                <span className="ld-step" aria-hidden="true">3</span>Cut away
              </h3>
              <p>
                In that same block every vault stops counting keys of the broken algorithm, and the other group carries the vault on its
                own. If every group is gone, the vault freezes instead of paying a forger.
              </p>
            </li>
          </ol>
        </div>
      </section>

      <Section
        id="rules"
        title="The rules"
        lede={
          <>
            The vault enforces them on every call, whoever submits it. Read them in{" "}
            <a className="tlink" href={DOCS.vault} target="_blank" rel="noreferrer">
              CutawayVault.sol
            </a>
            .
          </>
        }
      >
        <ul className="ld-rules">
          <li>Up to your daily limit, any one live key moves money.</li>
          <li>Above it, every live group signs: your QoreX key and your reserve phrase.</li>
          <li>Policy changes need every live group and wait out a delay. Lose one group, and the other can start a slower recovery that your other keys can cancel.</li>
        </ul>
        <p className="ld-after">
          So a stolen lattice key takes at most one day&rsquo;s limit before a break is proven, and nothing after it.
        </p>
      </Section>

      <Section
        id="drill"
        title="One attacker, three vaults"
        lede="Same money, same forged ML-DSA-87 key. The drill runs it with real transactions on QoreChain testnet, and you press the buttons."
      >
        <div className="ld-drill">
          <div className="ld-vault">
            <span className="ld-letter">A</span>
            <div>
              <b>Workshop pqcVerify vault</b>
              <p>Drained. One lattice key, unaware of breaks.</p>
            </div>
            <Purse lost={20} label="All of vault A's money is gone." />
          </div>
          <div className="ld-vault">
            <span className="ld-letter">B</span>
            <div>
              <b>Canary-aware, no reserve</b>
              <p>Frozen. The attacker is stopped, and so is the owner, for good.</p>
            </div>
            <Purse lost={0} locked label="Vault B's money is frozen." />
          </div>
          <div className="ld-vault ok">
            <span className="ld-letter">C</span>
            <div>
              <b>Cutaway</b>
              <p>At most the daily limit, then 0. The owner recovers the rest with the reserve phrase.</p>
            </div>
            <Purse lost={2} label="Vault C loses one day's limit, the rest is recovered." />
          </div>
          <div className="ld-drill-cta">
            <Link className="btn primary" to="/drill">
              Run it on QoreChain testnet
            </Link>
            <span className="hint">No wallet and no funds needed. Drill keys are public on purpose.</span>
          </div>
        </div>
      </Section>

      <Section id="proof" title="Checked, not claimed" lede="Every number here comes from the test run in results/summary.json and links to its source.">
        <dl className="ld-numbers">
          <a href={DOCS.solidityTests} target="_blank" rel="noreferrer">
            <dt className="num">{s.tests.solidity.tests}</dt>
            <dd>
              Solidity tests, plus {s.tests.solidity.invariants} attacker invariants run {thousands(s.tests.solidity.invariantCallsEach)}{" "}
              calls each
            </dd>
          </a>
          <a href={DOCS.nativeTests} target="_blank" rel="noreferrer">
            <dt className="num">{s.tests.native.tests}</dt>
            <dd>tests of the Native-lane SLH-DSA verifier (CosmWasm)</dd>
          </a>
          <a href={DOCS.acvpSolidity} target="_blank" rel="noreferrer">
            <dt className="num">
              {s.vectors.acvpSolidity128s.passed}/{s.vectors.acvpSolidity128s.cases}
            </dt>
            <dd>NIST ACVP SLH-DSA-SHA2-128s signature checks pass in Solidity</dd>
          </a>
          <a href={DOCS.nativeTests} target="_blank" rel="noreferrer">
            <dt className="num">
              {s.vectors.acvpNative.passed}/{s.vectors.acvpNative.cases}
            </dt>
            <dd>NIST ACVP cases pass in the Native verifier, across {s.nativeVerifier.paramSets} parameter sets</dd>
          </a>
          <a href={DOCS.gasSolidity} target="_blank" rel="noreferrer">
            <dt className="num">≈{kGas(s.gas.slh128sEvmVerifyAvg)}</dt>
            <dd>
              gas to verify SLH-DSA-SHA2-128s in the EVM ({kGas(s.gas.slh128sEvmVerifyMin)} to {kGas(s.gas.slh128sEvmVerifyMax)}),{" "}
              {thousands(s.gas.slh128sSha256CallsPerVerify)} SHA-256 calls each
            </dd>
          </a>
          <a href={DOCS.summary} target="_blank" rel="noreferrer">
            <dt className="num">≈{kGas(s.gas.slh256sNativeExec)}</dt>
            <dd>gas for an SLH-DSA-SHA2-256s check on the Native lane, reached through the cross-VM bridge</dd>
          </a>
          <a href={DOCS.slh128s} target="_blank" rel="noreferrer">
            <dt className="num">
              {s.sizes.slh128sPublicKey} B<i>/</i>
              {thousands(s.sizes.slh128sSignature)} B
            </dt>
            <dd>SLH-DSA-SHA2-128s public key and signature</dd>
          </a>
          <a href={DOCS.summary} target="_blank" rel="noreferrer">
            <dt className="num">
              {s.sizes.slh256sPublicKey} B<i>/</i>
              {thousands(s.sizes.slh256sSignature)} B
            </dt>
            <dd>
              SLH-DSA-SHA2-256s public key and signature (ML-DSA-87: {thousands(s.sizes.mlDsa87PublicKey)} B and{" "}
              {thousands(s.sizes.mlDsa87Signature)} B)
            </dd>
          </a>
        </dl>
      </Section>

      <section id="developers" className="ld-section" aria-labelledby="developers-title">
        <div className="container">
          <header className="ld-head ld-head-wide">
            <h2 id="developers-title">Build on it</h2>
            <p className="ld-lede">
              A vault depends on signature families, not on one algorithm. Any contract can read the Break Registry, and the SDK makes
              reserve keys from a phrase.
            </p>
          </header>
          <div className="ld-code">
            <Code lang="sol" file="GuardedRelease.sol" code={SOLIDITY} note="ISignatureFamily + IBreakRegistry" />
            <Code lang="ts" file="reserve.ts" code={SDK} note="@cutaway/sdk" />
          </div>
          <p className="ld-code-links">
            <a className="tlink" href={DOCS.family} target="_blank" rel="noreferrer">
              ISignatureFamily
            </a>
            <a className="tlink" href={DOCS.registry} target="_blank" rel="noreferrer">
              BreakRegistry
            </a>
            <a className="tlink" href={DOCS.keys} target="_blank" rel="noreferrer">
              sdk/keys.ts
            </a>
          </p>
        </div>
      </section>

      <Section
        id="limits"
        title="What it does not claim"
        lede={
          <>
            The full list is in the{" "}
            <a className="tlink" href={DOCS.notClaimed} target="_blank" rel="noreferrer">
              threat model
            </a>
            .
          </>
        }
      >
        <ul className="ld-limits">
          <li>
            <b>Canaries catch public breaks, not silent ones.</b> Someone who can forge ML-DSA-87 and stays quiet never claims a bounty.
            The daily limit is what bounds that loss.
          </li>
          <li>
            <b>Testnet only.</b> QoreChain&rsquo;s post-quantum precompiles are not active on mainnet yet.
          </li>
          <li>
            <b>Not externally audited.</b> The SLH-DSA verifiers pass the NIST vectors listed above, which is not the same as an audit.
          </li>
        </ul>
        <div className="ld-close">
          <Link className="btn primary" to="/app/new">
            Create a vault
          </Link>
          <Link className="btn ghost" to="/registry">
            See the Break Registry
          </Link>
        </div>
      </Section>
    </>
  );
}
