import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Addr, Notice, TxRow, useElapsed, type VerdictKind } from "../components/ui";
import { api, RelayerError, type DrillBalances, type DrillResponse, type DrillState, type DrillStep, type TxOutcome } from "../lib/api";
import { useDeployment } from "../lib/deployment";
import { MODE_TEXT } from "../lib/families";
import { fmtElapsed, fmtQor } from "../lib/format";
import { DOCS } from "../lib/links";
import { navigate, useLocation } from "../router";
import "./drill.css";

// ------------------------------------------------------------------ the script

const STEPS: { key: DrillStep; title: string; button: string; text: string; expect: TxOutcome["status"][]; notes: string[] }[] = [
  {
    key: "silent",
    title: "Silent break",
    button: "Silent break",
    text: "The attacker can forge the owner's ML-DSA-87 signatures and nobody has proven a break yet. It tries to empty A and C, then takes C's daily allowance.",
    expect: ["success", "reverted", "success"],
    notes: [
      "One forged lattice signature is all this vault asks for.",
      "Above the daily limit every live group must sign, and the attacker has no reserve key.",
      "Up to the daily limit one live key is enough. This is the most a silent break costs per day.",
    ],
  },
  {
    key: "prove",
    title: "Prove the break",
    button: "Prove the break",
    text: "Someone submits a forged signature for the drill registry's ML-DSA-87 canary. pqcVerify accepts it, the canary dies, and in this block every vault reading the registry stops counting ML-DSA-87.",
    expect: ["success"],
    notes: ["Nobody holds the canary key, so a valid signature for it proves ML-DSA-87 broken."],
  },
  {
    key: "after",
    title: "Attack after the proof",
    button: "Attack after the proof",
    text: "The attacker tries again with the same forged key, against B and C.",
    expect: ["reverted", "reverted"],
    notes: [
      "B's only key is ML-DSA-87, which no longer counts. Nothing moves.",
      "ML-DSA-87 no longer counts in C. The forged key moves nothing.",
    ],
  },
  {
    key: "rescue",
    title: "Rescue with the reserve",
    button: "Rescue with the reserve",
    text: "The owners move everything home. C's owner signs with the reserve phrase, two SLH-DSA keys that rely on hash functions only. B's owner has only the lattice key.",
    expect: ["success", "reverted"],
    notes: ["The reserve group alone now carries C.", "B has no reserve, so its owner is locked out as well."],
  },
];

const SETUP_STAGES = [
  { at: 0, text: "Deploying a drill Break Registry with the published canary keys" },
  { at: 7, text: "Signing the vault creation texts with the drill owner's keys" },
  { at: 12, text: "Creating and funding vaults A, B and C in one transaction" },
  { at: 26, text: "Waiting for the receipt and reading balances" },
];

const STEP_ESTIMATE: Record<DrillStep, string> = {
  silent: "three transactions, about 20 s",
  prove: "one transaction, about 10 s",
  after: "two transactions, about 15 s",
  rescue: "two transactions and a reserve signature, about 30 s",
};

type Snapshot = { step: DrillStep | "setup"; balances: DrillBalances };
type Persisted = { id: number; history: Snapshot[] };

const KEY = (id: number) => `cutaway.drill.${id}`;
const save = (p: Persisted) => {
  try {
    localStorage.setItem(KEY(p.id), JSON.stringify(p));
    localStorage.setItem("cutaway.drill.last", String(p.id));
  } catch {
    /* storage unavailable */
  }
};
const load = (id: number): Persisted | null => {
  try {
    const s = localStorage.getItem(KEY(id));
    return s ? (JSON.parse(s) as Persisted) : null;
  } catch {
    return null;
  }
};

function verdictFor(step: DrillStep, tx: TxOutcome & { label: string }): { kind: VerdictKind; text: string } {
  if (step === "prove") return tx.status === "success" ? { kind: "done", text: "Break proven" } : { kind: "neutral", text: "Proof refused" };
  if (/owner/i.test(tx.label)) return tx.status === "success" ? { kind: "done", text: "Recovered" } : { kind: "locked", text: "Owner locked out" };
  if (tx.status === "success") return { kind: "taken", text: /allowance|limit/i.test(tx.label) ? "Taken, within limit" : "Taken" };
  return { kind: "refused", text: "Refused" };
}

// ------------------------------------------------------------------ money accounting from snapshots

interface Flow {
  taken: number;
  recovered: number;
}
function flows(history: Snapshot[]): Record<"A" | "B" | "C", Flow> {
  const out = { A: { taken: 0, recovered: 0 }, B: { taken: 0, recovered: 0 }, C: { taken: 0, recovered: 0 } };
  for (let i = 1; i < history.length; i++) {
    const prev = history[i - 1].balances, cur = history[i].balances;
    for (const v of ["A", "B", "C"] as const) {
      const d = Number(prev[v]) - Number(cur[v]);
      if (d <= 0) continue;
      if (history[i].step === "rescue") out[v].recovered += d;
      else out[v].taken += d;
    }
  }
  return out;
}

// ------------------------------------------------------------------ page

export default function Drill() {
  const dep = useDeployment();
  const { search } = useLocation();
  const idParam = search.get("id");
  const [drill, setDrill] = useState<DrillState | null>(null);
  const [history, setHistory] = useState<Snapshot[]>([]);
  const [busy, setBusy] = useState<null | { what: DrillStep | "setup"; since: number }>(null);
  const [error, setError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const elapsed = useElapsed(Boolean(busy), busy?.since);
  const logRef = useRef<HTMLOListElement>(null);

  const balances = history.at(-1)?.balances;

  const apply = useCallback((r: DrillResponse, step: Snapshot["step"], base: Snapshot[]) => {
    const next = [...base, { step, balances: r.balances }];
    setDrill(r.drill);
    setHistory(next);
    save({ id: r.drill.id, history: next });
  }, []);

  // restore a drill from ?id= (shareable link) once the relayer answers
  useEffect(() => {
    if (!idParam || drill || dep.relayer !== "online") return;
    const id = Number(idParam);
    if (!Number.isInteger(id) || id < 0) return;
    setRestoring(true);
    api
      .drill(id)
      .then((r) => {
        const saved = load(id);
        const h: Snapshot[] = saved?.history?.length ? saved.history : [{ step: "setup", balances: r.balances }];
        // keep the latest balances from the chain
        if (JSON.stringify(h.at(-1)!.balances) !== JSON.stringify(r.balances)) h.push({ step: lastStep(r.drill) ?? "setup", balances: r.balances });
        setDrill(r.drill);
        setHistory(h);
      })
      .catch((e: RelayerError) => setError(e.status === 404 ? `Drill ${id} is no longer held by the relayer. Start a new one.` : e.message))
      .finally(() => setRestoring(false));
  }, [idParam, drill, dep.relayer]);

  async function start() {
    setError(null);
    setBusy({ what: "setup", since: Date.now() });
    try {
      const r = await api.newDrill();
      apply(r, "setup", []);
      navigate(`/drill?id=${r.drill.id}`, { replace: true });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function run(step: DrillStep) {
    if (!drill) return;
    setError(null);
    setBusy({ what: step, since: Date.now() });
    try {
      const r = await api.step(drill.id, step);
      apply(r, step, history);
      requestAnimationFrame(() => document.getElementById(`step-${step}`)?.scrollIntoView({ behavior: "smooth", block: "nearest" }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  function reset() {
    setDrill(null);
    setHistory([]);
    setError(null);
    navigate("/drill", { replace: true });
  }

  const done = (k: DrillStep) => Boolean(drill?.steps[k]);
  const nextStep = STEPS.find((s) => !done(s.key))?.key;
  const finished = done("rescue");
  const f = useMemo(() => flows(history), [history]);
  const funded = drill ? Number(drill.funded) : undefined;
  const offline = dep.relayer === "offline";

  return (
    <div className="page dr">
      <div className="container">
        <header className="dr-head">
          <div>
            <h1>
              The <span className="nw">lattice-break</span> drill
            </h1>
            <p className="lede">
              Three vaults hold the same money for the same owner. An attacker holds a forged <span className="nw">ML-DSA-87</span> key. You run each step, and every
              step is a real transaction on QoreChain testnet.
            </p>
          </div>
          <div className="dr-head-side">
            <RelayerChip state={dep.relayer} />
            <p className="hint">
              No wallet, no funds. The drill uses its own registry whose canary keys are{" "}
              <a className="tlink" href={DOCS.drillKeys} target="_blank" rel="noreferrer">
                published on purpose
              </a>
              ; real vaults never read it.
            </p>
          </div>
        </header>

        {offline && !drill && (
          <Notice>
            <b>The drill service is offline.</b> It runs on the Cutaway relayer at <span className="mono">{dep.relayerUrl}</span>, which
            pays the gas. Nothing can be sent until it answers. The script below shows what each step does.
          </Notice>
        )}
        {error && (
          <div className="dr-error">
            <Notice tone="err">
              <b>That did not go through.</b> {error}
            </Notice>
          </div>
        )}

        {/* the three vaults */}
        <section className="dr-vaults" aria-label="Vaults">
          <VaultCard
            letter="A"
            title="Workshop vault"
            sub="QDayVault from the QoreChain workshop: one ML-DSA-87 key, checked with pqcVerify, unaware of breaks."
            address={drill?.control}
            balance={balances?.A}
            funded={funded}
            flow={f.A}
            mode={null}
            outcome={done("silent") ? { tone: "bad", text: "Drained" } : undefined}
          />
          <VaultCard
            letter="B"
            title="Canary-aware, no reserve"
            sub="A Cutaway vault with only the ML-DSA-87 key. It knows about breaks, but has nothing to fall back on."
            address={drill?.mainOnly}
            balance={balances?.B}
            funded={funded}
            flow={f.B}
            mode={balances ? balances.modeB : undefined}
            outcome={balances && balances.modeB === 3 ? { tone: "lock", text: "Frozen, owner locked out" } : undefined}
          />
          <VaultCard
            letter="C"
            title="Cutaway"
            sub={`ML-DSA-87 main key plus an SLH-DSA reserve${drill ? ` (${drill.reserveSet === "slh256s" ? "SHA2-256s on the Native lane and SHA2-128s in the EVM" : "SHA2-128s in the EVM"})` : ""}.`}
            address={drill?.cutaway}
            balance={balances?.C}
            funded={funded}
            flow={f.C}
            mode={balances ? balances.modeC : undefined}
            outcome={finished ? { tone: "good", text: "Recovered by the owner" } : done("prove") ? { tone: "good", text: "Holding" } : undefined}
            highlight
          />
        </section>

        <div className="dr-canary">
          <span className={`chip ${balances?.latticeBroken ? "cut" : drill ? "live" : ""}`}>
            <i />
            Drill canary ML-DSA-87: {balances ? (balances.latticeBroken ? "dead" : "alive") : "not set up"}
          </span>
          {drill && (
            <span className="dr-canary-reg">
              registry <Addr value={drill.registry} />
            </span>
          )}
          <span className="hint">Mode: 0 every group live · 1 main cut away · 2 reserve cut away · 3 frozen</span>
        </div>

        {/* the steps */}
        <ol className="dr-steps" ref={logRef}>
          <li className={`dr-step ${drill ? "done" : busy?.what === "setup" ? "active" : "next"}`} id="step-setup">
            <StepHead n={0} title="Set up" state={drill ? "done" : busy?.what === "setup" ? "busy" : "next"} />
            <div className="dr-step-body">
              {!drill && (
                <>
                  <p className="dr-step-text">
                    A fresh drill registry and three vaults, created and funded by the relayer through the drill kit. Usually 20 to 40
                    seconds.
                  </p>
                  {busy?.what === "setup" ? (
                    <SetupProgress elapsedMs={elapsed} />
                  ) : (
                    <div className="dr-actions">
                      <button className="btn primary lg" type="button" onClick={start} disabled={offline || dep.relayer === "checking" || restoring}>
                        {restoring ? (
                          <>
                            <span className="spinner" aria-hidden="true" /> Loading drill
                          </>
                        ) : (
                          "Run the drill"
                        )}
                      </button>
                      {dep.relayer === "checking" && <span className="hint">Checking the relayer…</span>}
                    </div>
                  )}
                </>
              )}
              {drill && (
                <>
                  <p className="dr-step-text">
                    Drill {drill.id}: registry and vaults created, {fmtQor(drill.funded)} QOR in each vault.{" "}
                    <button type="button" className="tlink dr-reset" onClick={reset}>
                      Start over
                    </button>
                  </p>
                  <div className="txs">
                    {drill.setup.map((tx, i) => (
                      <TxRow
                        key={tx.hash}
                        tx={tx}
                        verdict={tx.status === "success" ? "done" : "neutral"}
                        verdictText={tx.status === "success" ? "Done" : "Failed"}
                        label={i === 0 ? "Drill Break Registry with the published canary keys" : `Vaults A, B and C, ${fmtQor(drill.funded)} QOR each`}
                      />
                    ))}
                  </div>
                </>
              )}
            </div>
          </li>

          {STEPS.map((s, i) => {
            const rec = drill?.steps[s.key];
            const isNext = Boolean(drill) && nextStep === s.key;
            const state = rec ? "done" : busy?.what === s.key ? "busy" : isNext ? "next" : "later";
            return (
              <li key={s.key} className={`dr-step ${state}`} id={`step-${s.key}`}>
                <StepHead n={i + 1} title={s.title} state={state} />
                <div className="dr-step-body">
                  <p className="dr-step-text">{s.text}</p>
                  {!rec && (
                    <div className="dr-actions">
                      <button
                        type="button"
                        className={`btn ${isNext ? "primary" : "ghost"}`}
                        disabled={!isNext || Boolean(busy) || offline}
                        onClick={() => run(s.key)}
                      >
                        {busy?.what === s.key && <span className="spinner" aria-hidden="true" />}
                        {s.button}
                      </button>
                      {busy?.what === s.key ? (
                        <span className="hint num" aria-live="polite">
                          Sending, {fmtElapsed(elapsed)} so far · {STEP_ESTIMATE[s.key]}
                        </span>
                      ) : (
                        isNext && <span className="hint">{STEP_ESTIMATE[s.key]}</span>
                      )}
                    </div>
                  )}
                  {rec && (
                    <div className="txs">
                      {rec.txs.map((tx, j) => {
                        const v = verdictFor(s.key, tx);
                        const asExpected = s.expect[j] === tx.status;
                        return (
                          <div key={tx.hash} className="dr-tx">
                            <TxRow tx={tx} verdict={v.kind} verdictText={v.text} />
                            {asExpected && s.notes[j] && <p className="tx-note">{s.notes[j]}</p>}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </li>
            );
          })}
        </ol>

        {finished && balances && drill && <Summary drill={drill} balances={balances} flow={f} />}

        <footer className="dr-foot">
          <p>
            Every row is a transaction the relayer sent through the Cutaway router; reverted rows were sent on purpose, so the refusal is
            on chain for anyone to check. The relayer pays gas and signs nothing for the vaults.{" "}
            <a className="tlink" href={DOCS.relayer} target="_blank" rel="noreferrer">
              Relayer source
            </a>{" "}
            ·{" "}
            <a className="tlink" href={DOCS.drillKit} target="_blank" rel="noreferrer">
              DrillKit.sol
            </a>
          </p>
        </footer>
      </div>
    </div>
  );
}

function lastStep(d: DrillState): DrillStep | undefined {
  return (["rescue", "after", "prove", "silent"] as DrillStep[]).find((k) => d.steps[k]);
}

// ------------------------------------------------------------------ pieces

function RelayerChip({ state }: { state: "checking" | "online" | "offline" }) {
  if (state === "checking")
    return (
      <span className="chip wait">
        <i />
        Checking the relayer
      </span>
    );
  if (state === "online")
    return (
      <span className="chip live">
        <i />
        Relayer online · QoreChain testnet
      </span>
    );
  return (
    <span className="chip cut">
      <i />
      Relayer offline
    </span>
  );
}

function StepHead({ n, title, state }: { n: number; title: string; state: string }) {
  return (
    <div className="dr-step-head">
      <span className="dr-step-n" aria-hidden="true">
        {state === "done" ? (
          <svg width="12" height="12" viewBox="0 0 12 12">
            <path d="M2 6.4l2.6 2.6L10 3.4" fill="none" stroke="currentColor" strokeWidth="1.5" />
          </svg>
        ) : state === "busy" ? (
          <span className="spinner" />
        ) : (
          n
        )}
      </span>
      <h2>{title}</h2>
      {state === "done" && <span className="sr-only">(done)</span>}
    </div>
  );
}

function SetupProgress({ elapsedMs }: { elapsedMs: number }) {
  const s = elapsedMs / 1000;
  const current = SETUP_STAGES.reduce((acc, st, i) => (s >= st.at ? i : acc), 0);
  return (
    <div className="dr-setup" aria-live="polite">
      <ol>
        {SETUP_STAGES.map((st, i) => (
          <li key={st.text} data-state={i < current ? "past" : i === current ? "now" : "later"}>
            <i aria-hidden="true" />
            {st.text}
          </li>
        ))}
      </ol>
      <p className="hint num">
        {fmtElapsed(elapsedMs)} elapsed. Stages follow the usual timing; the result comes from the chain when the relayer answers.
      </p>
    </div>
  );
}

function VaultCard(props: {
  letter: string;
  title: string;
  sub: string;
  address?: string;
  balance?: string;
  funded?: number;
  flow: Flow;
  mode: number | null | undefined;
  outcome?: { tone: "good" | "bad" | "lock"; text: string };
  highlight?: boolean;
}) {
  const { balance, funded, flow } = props;
  const n = 20;
  let kept = n, taken = 0, home = 0;
  if (balance !== undefined && funded) {
    taken = Math.round((flow.taken / funded) * n);
    home = Math.round((flow.recovered / funded) * n);
    kept = Math.max(0, n - taken - home);
    // if the vault lost money we could not attribute (restored without history), show it as gone
    const inVault = Math.round((Number(balance) / funded) * n);
    if (inVault < kept) {
      taken += kept - inVault;
      kept = inVault;
    }
  }
  const locked = props.mode === 3;
  const m = props.mode !== null && props.mode !== undefined ? MODE_TEXT[props.mode] : undefined;
  return (
    <article className={`dr-vault${props.highlight ? " hl" : ""}`} aria-label={`Vault ${props.letter}: ${props.title}`}>
      <header>
        <span className="dr-letter">{props.letter}</span>
        <div>
          <h3>{props.title}</h3>
          <p>{props.sub}</p>
        </div>
      </header>
      <div className="bal">
        <span className="bal-n num">{balance !== undefined ? fmtQor(balance) : "—"}</span>
        <span className="bal-u">QOR</span>
      </div>
      <div className="dr-purse" role="img" aria-label={balance !== undefined ? `${kept} of 20 parts in the vault, ${taken} taken by the attacker, ${home} recovered by the owner` : "Not set up"}>
        {Array.from({ length: n }, (_, i) => {
          const kind = balance === undefined ? "empty" : i < kept ? (locked ? "locked" : "kept") : i < kept + home ? "home" : "taken";
          return <i key={i} data-k={kind} />;
        })}
      </div>
      <dl className="dr-flow num">
        <div>
          <dt>to attacker</dt>
          <dd className={flow.taken > 0 ? "bad" : ""}>{balance !== undefined ? fmtQor(flow.taken) : "—"}</dd>
        </div>
        <div>
          <dt>to owner</dt>
          <dd className={flow.recovered > 0 ? "good" : ""}>{balance !== undefined ? fmtQor(flow.recovered) : "—"}</dd>
        </div>
      </dl>
      <footer>
        {props.mode === null ? (
          <span className="chip">
            <i />
            no modes, unaware of breaks
          </span>
        ) : m ? (
          <span className={`chip ${m.tone}`}>
            <i />
            <span className="mono">mode {props.mode}</span> {m.label}
          </span>
        ) : (
          <span className="chip">
            <i />
            mode —
          </span>
        )}
        {props.outcome && (
          <span className={`dr-outcome ${props.outcome.tone}`}>{props.outcome.text}</span>
        )}
      </footer>
      {props.address && (
        <div className="dr-addr">
          <Addr value={props.address} />
        </div>
      )}
    </article>
  );
}

function Summary({ drill, balances, flow }: { drill: DrillState; balances: DrillBalances; flow: Record<"A" | "B" | "C", Flow> }) {
  const aLost = flow.A.taken || Number(drill.funded) - Number(balances.A);
  return (
    <section className="dr-summary" aria-label="Result">
      <h2>Result</h2>
      <p>
        <span className="bad">A lost {fmtQor(aLost)} QOR, all of it.</span>{" "}
        <span className="lock">B is frozen with {fmtQor(balances.B)} QOR inside, its owner locked out.</span>{" "}
        <span className="good">
          C lost {fmtQor(flow.C.taken)} QOR, the daily allowance taken before the proof, and its owner recovered{" "}
          {fmtQor(flow.C.recovered)} QOR with the reserve phrase.
        </span>
      </p>
    </section>
  );
}
