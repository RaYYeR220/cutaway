import { useEffect, useMemo, useRef, useState } from "react";
import { bytesToHex, hexToString, type Hex } from "viem";
import { CutawayFactoryAbi } from "@cutaway/sdk/abi";
import { Addr, CopyButton, Notice, TxRow } from "../../components/ui";
import { connect, useQorex } from "../../lib/account";
import { api, type TxOutcome } from "../../lib/api";
import { pub, toQor1, ZERO_ADDRESS } from "../../lib/chain";
import { useDeployment } from "../../lib/deployment";
import { fmtDuration, fmtQor, short, toWei } from "../../lib/format";
import { signWithQorex } from "../../lib/qorex";
import { mainModuleKey, mainSignature, pqcPublicKey } from "../../lib/pqc";
import { isReservePhrase, newReservePhrase, reservePublicKeys, signWithReserve, type ReservePublicKeys } from "../../lib/reserve";
import { Link } from "../../router";
import { Progress, updateTask, type Task } from "./Progress";
import "./app.css";

const DELAYS = [
  { s: 600, label: "10 min" },
  { s: 3600, label: "1 hour" },
  { s: 86_400, label: "1 day" },
  { s: 3 * 86_400, label: "3 days" },
  { s: 7 * 86_400, label: "7 days" },
];

type Stage = "phrase" | "confirm" | "rules" | "create" | "done";

function pickThree(): number[] {
  const out = new Set<number>();
  const r = new Uint32Array(8);
  crypto.getRandomValues(r);
  for (const v of r) {
    out.add(v % 24);
    if (out.size === 3) break;
  }
  while (out.size < 3) out.add(Math.floor(Math.random() * 24));
  return [...out].sort((a, b) => a - b);
}

function randomSalt(): Hex {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

export default function NewVault() {
  const dep = useDeployment();
  const q = useQorex();
  const [stage, setStage] = useState<Stage>("phrase");
  const [phrase, setPhrase] = useState(() => newReservePhrase());
  const [own, setOwn] = useState(false);
  const [ownText, setOwnText] = useState("");
  const [wrote, setWrote] = useState(false);
  const [checks] = useState(pickThree);
  const [answers, setAnswers] = useState<string[]>(["", "", ""]);
  const [limit, setLimit] = useState("1");
  const [delay, setDelay] = useState(86_400);
  const [keys, setKeys] = useState<ReservePublicKeys | null>(null);
  const [keysErr, setKeysErr] = useState<string | null>(null);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ vault: Hex; tx: TxOutcome } | null>(null);

  const words = useMemo(() => phrase.trim().split(/\s+/), [phrase]);
  const ownValid = isReservePhrase(ownText);
  const confirmOk = checks.every((i, j) => answers[j].trim().toLowerCase() === words[i]);
  const limitWei = toWei(limit);
  const nativeReady = dep.nativeReady && Boolean(dep.addr("SlhDsaSha2_256sNativeFamily"));
  const factory = dep.addr("CutawayFactory");
  const registry = dep.addr("BreakRegistry");
  const deployed = Boolean(factory && registry && dep.addr("MlDsa87AccountFamily") && dep.addr("SlhDsaSha2_128sFamily"));

  // derive the public reserve keys in the worker as soon as the phrase is settled; moving from
  // Rules to Sign keeps `wantKeys` true, so a derivation in flight is not thrown away
  const wantKeys = stage === "rules" || stage === "create";

  // bring the new step into view when it changes
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    const el = document.querySelector(".ap-stages");
    if (el && el.getBoundingClientRect().top < 0) el.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [stage]);
  useEffect(() => {
    if (!wantKeys || keys || !phrase) return;
    let live = true;
    setKeysErr(null);
    reservePublicKeys(phrase)
      .then((k) => live && setKeys(k))
      .catch((e) => live && setKeysErr((e as Error).message));
    return () => {
      live = false;
    };
  }, [wantKeys, phrase, keys]);

  function download() {
    const body = [
      "Cutaway reserve phrase",
      "",
      ...words.map((w, i) => `${String(i + 1).padStart(2, " ")}. ${w}`),
      "",
      "These 24 words are your vault's reserve keys (SLH-DSA-SHA2-128s and SLH-DSA-SHA2-256s).",
      "Anyone who has them can sign for the reserve group. Keep them offline.",
    ].join("\n");
    const url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "cutaway-reserve-phrase.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function create() {
    if (!q.account || !keys || !limitWei || !factory || !registry) return;
    setError(null);
    setBusy(true);
    // The vault pins the ML-DSA-87 key the account has on chain today; a later rotation of the
    // account key (by anyone) does not change which key the vault accepts.
    const mainPk = await pqcPublicKey(q.account.qor1);
    if (!mainPk) {
      setError("This account has no ML-DSA-87 key on chain yet. Send one transaction from QoreX first.");
      setBusy(false);
      return;
    }
    const recoveryDelay = BigInt(Math.min(Math.max(delay * 7, 3600), 30 * 86_400));
    const policy = {
      modules: [
        { family: dep.addr("MlDsa87AccountFamily")!, group: 0, key: mainModuleKey(q.account.evm, mainPk) },
        ...(nativeReady ? [{ family: dep.addr("SlhDsaSha2_256sNativeFamily")!, group: 1, key: keys.slh256s }] : []),
        { family: dep.addr("SlhDsaSha2_128sFamily")!, group: 1, key: keys.slh128s },
      ],
      assets: [ZERO_ADDRESS],
      dailyLimits: [limitWei],
      policyDelay: BigInt(delay),
      recoveryDelay,
    };
    const salt = randomSalt();
    let t: Task[] = [
      { id: "msg", text: "Reading the creation text from the factory", state: "wait" },
      { id: "main", text: "Signing with QoreX (ML-DSA-87)", eta: "a click in QoreX", state: "wait" },
      { id: "r256", text: "Signing with the reserve key SLH-DSA-SHA2-256s", eta: "9 s", state: nativeReady ? "wait" : "skip" },
      { id: "r128", text: "Signing with the reserve key SLH-DSA-SHA2-128s", eta: "2 s", state: "wait" },
      { id: "send", text: "Creating the vault on QoreChain testnet", eta: "10 to 20 s", state: "wait" },
    ];
    const step = async <T,>(id: string, fn: () => Promise<T>): Promise<T> => {
      t = updateTask(t, id, { state: "run" });
      setTasks(t);
      try {
        const v = await fn();
        t = updateTask(t, id, { state: "done" });
        setTasks(t);
        return v;
      } catch (e) {
        t = updateTask(t, id, { state: "fail" });
        setTasks(t);
        throw e;
      }
    };
    setTasks(t);
    try {
      const [raw, vault] = await step("msg", () =>
        Promise.all([
          pub.readContract({ address: factory, abi: CutawayFactoryAbi, functionName: "createMessage", args: [registry, policy, salt] }) as Promise<Hex>,
          pub.readContract({ address: factory, abi: CutawayFactoryAbi, functionName: "predictVault", args: [registry, policy, salt] }) as Promise<Hex>,
        ]),
      );
      const text = hexToString(raw);
      const sigMain = mainSignature(mainPk, await step("main", () => signWithQorex(q.account!, text)));
      const sig256 = nativeReady ? await step("r256", () => signWithReserve(phrase, "slh256s", text)) : undefined;
      const sig128 = await step("r128", () => signWithReserve(phrase, "slh128s", text));
      const sigs = [sigMain, ...(sig256 ? [sig256] : []), sig128];
      const tx = await step("send", () => api.create({ registry, policy, salt, sigs }));
      if (tx.status !== "success") {
        setError(`The factory refused it: ${tx.reason ?? "reverted"}.`);
        setResult({ vault, tx });
        return;
      }
      setResult({ vault, tx });
      setPhrase(""); // the phrase lives on paper from here on
      setStage("done");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const stages: { key: Stage; label: string }[] = [
    { key: "phrase", label: "Reserve phrase" },
    { key: "confirm", label: "Confirm" },
    { key: "rules", label: "Rules" },
    { key: "create", label: "Sign and create" },
  ];
  const idx = stage === "done" ? 4 : stages.findIndex((s) => s.key === stage);

  return (
    <div className="page ap ap-new">
      <div className="container narrow">
        <header className="page-head">
          <Link className="ap-back" to="/app">
            Your vaults
          </Link>
          <h1>Create a vault</h1>
          <p className="lede">
            Two groups of keys will guard it: your QoreX key (ML-DSA-87, lattice) and a reserve of two SLH-DSA keys (hash-based) that come
            from 24 words you keep on paper.
          </p>
        </header>

        <ol className="ap-stages" aria-label="Steps">
          {stages.map((s, i) => (
            <li key={s.key} data-state={i < idx ? "done" : i === idx ? "now" : "later"} aria-current={i === idx ? "step" : undefined}>
              <span className="num">{i + 1}</span>
              {s.label}
            </li>
          ))}
        </ol>

        {!deployed && (
          <Notice>
            <b>Contracts are not deployed yet.</b> You can walk through the phrase and the rules; signing and creating need the factory on
            QoreChain testnet{dep.relayer === "offline" ? ` and the relayer at ${dep.relayerUrl}` : ""}.
          </Notice>
        )}

        {stage === "phrase" && (
          <section className="ap-card" aria-labelledby="phrase-title">
            <h2 id="phrase-title">Write down your reserve phrase</h2>
            <p className="ap-card-lede">
              These words are the reserve. They are shown once, never stored by this app and never sent anywhere. Write them on paper, in
              order, and keep them offline.
            </p>
            {!own ? (
              <>
                <ol className="ap-words" aria-label="Reserve phrase">
                  {words.map((w, i) => (
                    <li key={i}>
                      <span className="num">{i + 1}</span>
                      <b>{w}</b>
                    </li>
                  ))}
                </ol>
                <div className="ap-row-actions">
                  <span className="ap-copy">
                    <CopyButton text={phrase} label="Copy the phrase" /> Copy
                  </span>
                  <button type="button" className="btn ghost sm" onClick={() => window.print()}>
                    Print a sheet
                  </button>
                  <button type="button" className="btn ghost sm" onClick={download}>
                    Download .txt
                  </button>
                  <button
                    type="button"
                    className="btn quiet sm"
                    onClick={() => {
                      setPhrase(newReservePhrase());
                      setWrote(false);
                    }}
                  >
                    New words
                  </button>
                  <button type="button" className="btn quiet sm" onClick={() => setOwn(true)}>
                    I have a phrase
                  </button>
                </div>
                <p className="hint">A copied or downloaded phrase sits on this device until you delete it. Paper is safer.</p>
                <label className="ap-check">
                  <input type="checkbox" checked={wrote} onChange={(e) => setWrote(e.target.checked)} />
                  <span>I wrote the 24 words down, in order.</span>
                </label>
              </>
            ) : (
              <>
                <label className="field">
                  <span>Your 24-word reserve phrase</span>
                  <textarea
                    className="input mono"
                    rows={4}
                    value={ownText}
                    onChange={(e) => setOwnText(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                    aria-invalid={ownText !== "" && !ownValid}
                  />
                </label>
                {ownText !== "" && !ownValid && <p className="hint bad">That is not a valid 24-word phrase yet.</p>}
                <div className="ap-row-actions">
                  <button type="button" className="btn quiet sm" onClick={() => setOwn(false)}>
                    Generate new words instead
                  </button>
                </div>
              </>
            )}
            <div className="ap-nav">
              <span />
              <button
                type="button"
                className="btn primary"
                disabled={own ? !ownValid : !wrote}
                onClick={() => {
                  if (own) {
                    setPhrase(ownText.trim().toLowerCase().split(/\s+/).join(" "));
                    setKeys(null);
                    setStage("rules");
                  } else setStage("confirm");
                }}
              >
                Continue
              </button>
            </div>
            {/* the printable sheet: only visible on paper */}
            {!own && (
              <div className="print-sheet" aria-hidden="true">
                <h1>Cutaway reserve phrase</h1>
                <p>Your vault's reserve keys: SLH-DSA-SHA2-128s and SLH-DSA-SHA2-256s. Keep this sheet offline.</p>
                <ol>
                  {words.map((w, i) => (
                    <li key={i}>
                      <span>{i + 1}</span> {w}
                    </li>
                  ))}
                </ol>
                <p>Anyone holding these words can sign for the reserve group, up to the daily limit on their own.</p>
              </div>
            )}
          </section>
        )}

        {stage === "confirm" && (
          <section className="ap-card" aria-labelledby="confirm-title">
            <h2 id="confirm-title">Confirm three words</h2>
            <p className="ap-card-lede">From your paper copy, not from memory of the screen.</p>
            <div className="ap-confirm">
              {checks.map((wi, j) => {
                const v = answers[j].trim().toLowerCase();
                const ok = v === words[wi];
                return (
                  <label className="field" key={wi}>
                    <span>Word {wi + 1}</span>
                    <input
                      className="input mono"
                      value={answers[j]}
                      onChange={(e) => setAnswers((a) => a.map((x, k) => (k === j ? e.target.value : x)))}
                      spellCheck={false}
                      autoComplete="off"
                      autoCapitalize="none"
                      aria-invalid={v !== "" && !ok}
                      data-ok={ok}
                    />
                  </label>
                );
              })}
            </div>
            <div className="ap-nav">
              <button type="button" className="btn quiet" onClick={() => setStage("phrase")}>
                Back
              </button>
              <button type="button" className="btn primary" disabled={!confirmOk} onClick={() => setStage("rules")}>
                Continue
              </button>
            </div>
          </section>
        )}

        {stage === "rules" && (
          <section className="ap-card" aria-labelledby="rules-title">
            <h2 id="rules-title">Set the rules</h2>
            <p className="ap-card-lede">You can change them later; every live group signs a change, and it waits out the delay.</p>
            <label className="field">
              <span>Daily limit</span>
              <div className="input-wrap">
                <input className="input num" inputMode="decimal" value={limit} onChange={(e) => setLimit(e.target.value.replace(",", "."))} aria-invalid={!limitWei} />
                <span className="suffix">QOR a day</span>
              </div>
            </label>
            <p className="hint">
              Up to this much a day, either key alone can withdraw: your QoreX key or the reserve phrase. Above it, both sign. It is also
              the most a stolen key can take in a day.
            </p>
            <div className="field" style={{ marginTop: 22 }}>
              <span id="delay-label">Policy delay</span>
              <div className="seg" role="group" aria-labelledby="delay-label">
                {DELAYS.map((d) => (
                  <button key={d.s} type="button" aria-pressed={delay === d.s} onClick={() => setDelay(d.s)}>
                    {d.label}
                  </button>
                ))}
              </div>
            </div>
            <p className="hint">
              A change to keys or limits needs both groups and waits this long. If you lose one group, the other can start a recovery
              that waits {fmtDuration(Math.min(Math.max(delay * 7, 3600), 30 * 86_400))}; your other group can cancel a recovery you did
              not start.
            </p>
            <div className="ap-nav">
              <button type="button" className="btn quiet" onClick={() => setStage(own ? "phrase" : "confirm")}>
                Back
              </button>
              <button type="button" className="btn primary" disabled={!limitWei || limitWei === 0n} onClick={() => setStage("create")}>
                Continue
              </button>
            </div>
          </section>
        )}

        {stage === "create" && (
          <section className="ap-card" aria-labelledby="create-title">
            <h2 id="create-title">Sign and create</h2>
            <p className="ap-card-lede">
              Every key signs the factory's creation text, so no key joins a vault without its holder. The relayer pays the gas and signs
              nothing.
            </p>

            <dl className="ap-policy">
              <div>
                <dt>Main</dt>
                <dd>
                  <b>ML-DSA-87</b> · QoreX account{" "}
                  {q.account ? <span className="mono">{short(q.account.evm, 8, 6)}</span> : <span className="muted">connect below</span>}
                </dd>
              </div>
              {nativeReady && (
                <div>
                  <dt>Reserve</dt>
                  <dd>
                    <b>SLH-DSA-SHA2-256s</b> · Native lane{" "}
                    <span className="mono">{keys ? short(keys.slh256s, 10, 6) : keysErr ? "failed" : "deriving…"}</span>
                  </dd>
                </div>
              )}
              <div>
                <dt>Reserve</dt>
                <dd>
                  <b>SLH-DSA-SHA2-128s</b> · EVM <span className="mono">{keys ? short(keys.slh128s, 10, 6) : keysErr ? "failed" : "deriving…"}</span>
                </dd>
              </div>
              <div>
                <dt>Daily limit</dt>
                <dd>
                  {limitWei ? fmtQor(limitWei) : "—"} QOR, one key; above it, both groups
                </dd>
              </div>
              <div>
                <dt>Policy delay</dt>
                <dd>{fmtDuration(delay)}</dd>
              </div>
            </dl>
            {!nativeReady && deployed && (
              <p className="hint">The Native-lane verifier is not on the cross-VM bridge yet, so the reserve uses the EVM key alone for now.</p>
            )}
            {keysErr && <p className="hint bad">Could not derive the reserve keys: {keysErr}</p>}

            {!q.account && (
              <div className="ap-connect-inline">
                <button type="button" className="btn ghost" onClick={connect} disabled={q.connecting || !q.installed}>
                  {q.connecting && <span className="spinner" aria-hidden="true" />}
                  Connect QoreX
                </button>
                {!q.installed && <span className="hint">QoreX was not found in this browser.</span>}
                {q.error && <span className="hint bad">{q.error}</span>}
              </div>
            )}

            {tasks.length > 0 && <Progress tasks={tasks} />}
            {error && (
              <Notice tone="err">
                <b>Not created.</b> {error}
              </Notice>
            )}
            {result && result.tx.status !== "success" && (
              <div className="txs">
                <TxRow tx={result.tx} verdict="refused" verdictText="Refused" label="Create vault" />
              </div>
            )}

            <div className="ap-nav">
              <button type="button" className="btn quiet" onClick={() => setStage("rules")} disabled={busy}>
                Back
              </button>
              <button type="button" className="btn primary" onClick={create} disabled={busy || !q.account || !keys || !deployed || !limitWei}>
                {busy && <span className="spinner" aria-hidden="true" />}
                Sign and create
              </button>
            </div>
          </section>
        )}

        {stage === "done" && result && (
          <section className="ap-card ap-done" aria-labelledby="done-title">
            <span className="chip good">
              <i />
              Vault created
            </span>
            <h2 id="done-title">Your vault is live.</h2>
            <dl className="ap-kv">
              <div>
                <dt>EVM address</dt>
                <dd>
                  <Addr value={result.vault} full />
                </dd>
              </div>
              <div>
                <dt>Native address</dt>
                <dd>
                  <Addr value={toQor1(result.vault)} full link={false} />
                </dd>
              </div>
            </dl>
            <div className="txs">
              <TxRow tx={result.tx} verdict="done" verdictText="Created" label="Create vault through the factory" />
            </div>
            <div className="ap-fund">
              <h3>Fund it</h3>
              <p>
                Send QOR from QoreX to the vault address. On QoreChain the 0x and qor1 forms are the same account, so either one works.
                From then on the money answers to your QoreX key and to your paper phrase.
              </p>
            </div>
            <div className="ap-nav">
              <span />
              <Link className="btn primary" to={`/app/vault/${result.vault}`}>
                Open the vault
              </Link>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
