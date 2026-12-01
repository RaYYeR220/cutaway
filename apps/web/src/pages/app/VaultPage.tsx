import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { encodeFunctionData, hexToString, keccak256, toHex, type Hex } from "viem";
import { CutawayVaultAbi, ISignatureFamilyAbi } from "@cutaway/sdk/abi";
import { Addr, Notice, TxRow } from "../../components/ui";
import { connect, useActiveAddress, useQorex } from "../../lib/account";
import { api, type TxOutcome } from "../../lib/api";
import { isEvmAddress, pub, toQor1, ZERO_ADDRESS } from "../../lib/chain";
import { useDeployment } from "../../lib/deployment";
import { MODE_TEXT, MODULE_INFO } from "../../lib/families";
import { explainReason, fmtDuration, fmtQor, short, toWei } from "../../lib/format";
import { signWithQorex } from "../../lib/qorex";
import { mainSignature, pqcPublicKey } from "../../lib/pqc";
import { isReservePhrase, reservePublicKeys, signWithReserve } from "../../lib/reserve";
import { Link } from "../../router";
import { Progress, updateTask, type Task } from "./Progress";
import "./app.css";

interface Module {
  family: Hex;
  group: number;
  key: Hex;
}

function useVault(address: Hex | null) {
  return useQuery({
    queryKey: ["vault", address],
    enabled: Boolean(address),
    retry: 1,
    refetchInterval: 15_000,
    queryFn: async () => {
      const a = address!;
      const read = <T,>(functionName: string, args: unknown[] = []) =>
        pub.readContract({ address: a, abi: CutawayVaultAbi, functionName: functionName as any, args: args as any }) as Promise<T>;
      const code = await pub.getCode({ address: a });
      if (!code || code === "0x") throw new Error("No contract at this address on QoreChain testnet.");
      const [balance, mode, modules, liveness, remaining, limit, delay, pendingHash, pendingEta, recoveryDelay, pendingIsRecovery, registry] = await Promise.all([
        pub.getBalance({ address: a }),
        read<number>("mode"),
        read<Module[]>("modules"),
        read<boolean[]>("liveness"),
        read<bigint>("remainingToday", [ZERO_ADDRESS]),
        read<bigint>("dailyLimit", [ZERO_ADDRESS]),
        read<bigint>("policyDelay"),
        read<Hex>("pendingPolicyHash"),
        read<bigint>("pendingPolicyEta"),
        read<bigint>("recoveryDelay"),
        read<boolean>("pendingIsRecovery"),
        read<Hex>("registry"),
      ]);
      const names = await Promise.all(
        modules.map((m) =>
          (pub.readContract({ address: m.family, abi: ISignatureFamilyAbi, functionName: "name" }) as Promise<string>).catch(() => ""),
        ),
      );
      return { balance, mode: Number(mode), modules, liveness, remaining, limit, delay, pendingHash, pendingEta, recoveryDelay, pendingIsRecovery, registry, names };
    },
  });
}

export default function VaultPage({ address }: { address: string }) {
  const valid = isEvmAddress(address);
  const vault = valid ? (address as Hex) : null;
  const dep = useDeployment();
  const v = useVault(vault);
  const d = v.data;

  if (!valid)
    return (
      <div className="page ap">
        <div className="container narrow">
          <Notice tone="err">
            <b>That is not a vault address.</b> A vault address is 0x followed by 40 hex characters.
          </Notice>
        </div>
      </div>
    );

  const m = d ? MODE_TEXT[d.mode] : undefined;
  const spent = d ? (d.limit > d.remaining ? d.limit - d.remaining : 0n) : 0n;
  const pct = d && d.limit > 0n ? Number((spent * 1000n) / d.limit) / 10 : 0;

  return (
    <div className="page ap">
      <div className="container">
        <header className="ap-vhead">
          <Link className="ap-back" to="/app">
            Your vaults
          </Link>
          <div className="ap-vhead-row">
            <div>
              <h1>Vault</h1>
              <div className="ap-vaddrs">
                <Addr value={vault!} full />
                <Addr value={toQor1(vault!)} link={false} />
              </div>
            </div>
            {m && (
              <span className={`chip ${m.tone}`}>
                <i />
                <span className="mono">mode {d!.mode}</span> {m.label}
              </span>
            )}
          </div>
        </header>

        {v.isLoading && (
          <div className="ap-vgrid" aria-busy="true">
            <div className="ap-card skeleton" style={{ minHeight: 260 }} />
            <div className="ap-card skeleton" style={{ minHeight: 260 }} />
          </div>
        )}
        {v.error && (
          <Notice tone="err">
            <b>Could not read this vault.</b> {(v.error as Error).message.split("\n")[0]}
          </Notice>
        )}

        {d && (
          <div className="ap-vgrid">
            <div className="ap-vcol">
              <section className="ap-card" aria-label="Balance">
                <span className="ap-label">Balance</span>
                <div className="bal">
                  <span className="bal-n num">{fmtQor(d.balance)}</span>
                  <span className="bal-u">QOR</span>
                </div>
                <div className="ap-meter" role="img" aria-label={`Spent today ${fmtQor(spent)} of ${fmtQor(d.limit)} QOR`}>
                  <div className="ap-meter-bar">
                    <i style={{ width: `${Math.min(100, pct)}%` }} />
                  </div>
                  <div className="ap-meter-legend num">
                    <span>
                      {fmtQor(d.remaining)} QOR left today with one key
                    </span>
                    <span>
                      limit {fmtQor(d.limit)} QOR
                    </span>
                  </div>
                </div>
                <dl className="ap-kv compact">
                  <div>
                    <dt>Policy delay</dt>
                    <dd>{fmtDuration(Number(d.delay))}</dd>
                  </div>
                  <div>
                    <dt>Pending change</dt>
                    <dd>
                      {/^0x0+$/.test(d.pendingHash) ? (
                        "none"
                      ) : (
                        <>
                          <span className="mono">{short(d.pendingHash, 10, 6)}</span>, applies after{" "}
                          {new Date(Number(d.pendingEta) * 1000).toLocaleString()}
                        </>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>Registry</dt>
                    <dd>
                      <Addr value={d.registry} />
                      {dep.addr("BreakRegistry") && d.registry.toLowerCase() !== dep.addr("BreakRegistry")!.toLowerCase() && (
                        <span className="hint"> (not the public registry)</span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>Recovery delay</dt>
                    <dd className="num">
                      {fmtDuration(Number(d.recoveryDelay))}
                      {d.pendingIsRecovery && <span className="hint"> · a recovery is pending</span>}
                    </dd>
                  </div>
                </dl>
              </section>

              <section className="ap-card" aria-labelledby="keys-title">
                <h2 id="keys-title" className="ap-label">
                  Keys
                </h2>
                <ul className="ap-keys">
                  {d.modules.map((mod, i) => {
                    const cname = dep.nameOf(mod.family);
                    const info = cname ? MODULE_INFO[cname] : undefined;
                    const live = d.liveness[i];
                    return (
                      <li key={i} data-live={live}>
                        <span className={`ap-key-dot ${mod.group === 0 ? "main" : "res"}`} aria-hidden="true" />
                        <div>
                          <b>
                            {mod.group === 0 ? "Main" : "Reserve"} · {info?.title ?? d.names[i] ?? short(mod.family)}
                          </b>
                          <span>{info?.detail ?? "signature family"}</span>
                          <span className="mono">{short(mod.key, 10, 8)}</span>
                        </div>
                        {live ? (
                          <span className="chip good">
                            <i />
                            live
                          </span>
                        ) : (
                          <span className="chip cut">
                            <i />
                            cut away
                          </span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </section>
            </div>

            <Withdraw vault={vault!} data={d} onDone={() => v.refetch()} />
          </div>
        )}
      </div>
    </div>
  );
}

function Withdraw({
  vault,
  data: d,
  onDone,
}: {
  vault: Hex;
  data: NonNullable<ReturnType<typeof useVault>["data"]>;
  onDone: () => void;
}) {
  const dep = useDeployment();
  const q = useQorex();
  const me = useActiveAddress();
  const qc = useQueryClient();
  const [amount, setAmount] = useState("");
  const [to, setTo] = useState("");
  const [phrase, setPhrase] = useState("");
  const [showPhrase, setShowPhrase] = useState(false);
  const [which, setWhich] = useState<"slh128s" | "slh256s">("slh128s");
  const [tasks, setTasks] = useState<Task[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tx, setTx] = useState<TxOutcome | null>(null);

  const recipient = (to || me.evm || "") as string;
  const wei = toWei(amount);
  const frozen = d.mode === 3;

  const idx = useMemo(() => {
    const mainIdx = d.modules.findIndex((m, i) => m.group === 0 && d.liveness[i]);
    const reserve = d.modules
      .map((m, i) => ({ i, m, which: MODULE_INFO[dep.nameOf(m.family) ?? "MlDsa87Family"]?.reserveKey }))
      .filter((x) => x.m.group === 1 && d.liveness[x.i] && x.which);
    return { mainIdx, reserve };
  }, [d, dep]);

  const mainLive = idx.mainIdx >= 0;
  const reserveLive = idx.reserve.length > 0;
  const above = wei !== null && wei > d.remaining;
  // below the limit one live key is enough: QoreX while the main key is live, else the reserve.
  // above it every live group signs.
  const useMain = mainLive;
  const useReserve = reserveLive && (above || !mainLive);
  const reserveChoice = idx.reserve.find((r) => r.which === which) ?? idx.reserve[0];
  // the main key is the account (20 bytes) followed by the hash of the ML-DSA-87 key it pinned
  const mainKey = mainLive ? d.modules[idx.mainIdx].key.toLowerCase() : undefined;
  const mainAccount = mainKey ? mainKey.slice(0, 42) : undefined;
  const wrongAccount = useMain && q.account && mainAccount && q.account.evm.toLowerCase() !== mainAccount;
  const phraseOk = !useReserve || isReservePhrase(phrase);

  const ready =
    !frozen && wei !== null && wei > 0n && isEvmAddress(recipient) && (!useMain || Boolean(q.account)) && phraseOk && !busy && dep.relayer === "online";

  async function submit() {
    if (!wei) return;
    setError(null);
    setTx(null);
    setBusy(true);
    let t: Task[] = [
      { id: "msg", text: "Reading the withdrawal text from the vault", state: "wait" },
      ...(useReserve ? [{ id: "check", text: "Checking the phrase against this vault's reserve keys", eta: "1 s", state: "wait" as const }] : []),
      ...(useMain ? [{ id: "main", text: "Signing with QoreX (ML-DSA-87)", eta: "a click in QoreX", state: "wait" as const }] : []),
      ...(useReserve
        ? [
            {
              id: "res",
              text: `Signing with the reserve key ${reserveChoice?.which === "slh256s" ? "SLH-DSA-SHA2-256s" : "SLH-DSA-SHA2-128s"}`,
              eta: reserveChoice?.which === "slh256s" ? "9 s" : "2 s",
              state: "wait" as const,
            },
          ]
        : []),
      { id: "send", text: "Sending through the relayer", eta: "10 to 20 s", state: "wait" },
    ];
    const step = async <T,>(id: string, fn: () => Promise<T>): Promise<T> => {
      t = updateTask(t, id, { state: "run" });
      setTasks(t);
      try {
        const out = await fn();
        t = updateTask(t, id, { state: "done" });
        setTasks(t);
        return out;
      } catch (e) {
        t = updateTask(t, id, { state: "fail" });
        setTasks(t);
        throw e;
      }
    };
    setTasks(t);
    try {
      const deadline = BigInt(Math.floor(Date.now() / 1000) + 900);
      // every signed action carries its own id, so signatures prepared in advance never go stale
      const id = keccak256(toHex(crypto.getRandomValues(new Uint8Array(32))));
      const text = await step("msg", async () => {
        const raw = (await pub.readContract({
          address: vault,
          abi: CutawayVaultAbi,
          functionName: "withdrawMessage",
          args: [ZERO_ADDRESS, recipient as Hex, wei, id, deadline],
        })) as Hex;
        return hexToString(raw);
      });
      const sigs: Hex[] = d.modules.map(() => "0x");
      if (useReserve && reserveChoice) {
        await step("check", async () => {
          const keys = await reservePublicKeys(phrase);
          const onchain = d.modules[reserveChoice.i].key.toLowerCase();
          if (keys[reserveChoice.which!].toLowerCase() !== onchain) throw new Error("This phrase does not belong to this vault's reserve.");
        });
      }
      if (useMain) {
        const pk = await pqcPublicKey(q.account!.qor1);
        if (!pk || `0x${mainKey!.slice(42)}` !== keccak256(pk).toLowerCase()) {
          throw new Error("Your account's ML-DSA-87 key is not the one this vault pinned. Use the reserve, or start a recovery.");
        }
        sigs[idx.mainIdx] = mainSignature(pk, await step("main", () => signWithQorex(q.account!, text)));
      }
      if (useReserve && reserveChoice) sigs[reserveChoice.i] = await step("res", () => signWithReserve(phrase, reserveChoice.which!, text));
      const data = encodeFunctionData({ abi: CutawayVaultAbi, functionName: "withdraw", args: [ZERO_ADDRESS, recipient as Hex, wei, deadline, id, sigs] });
      const out = await step("send", () => api.relay(vault, data));
      setTx(out);
      setPhrase("");
      if (out.status === "success") setAmount("");
      onDone();
      qc.invalidateQueries({ queryKey: ["my-vaults"] });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="ap-card ap-withdraw" aria-labelledby="wd-title">
      <h2 id="wd-title">Withdraw</h2>
      {frozen ? (
        <Notice tone="err">
          <b>This vault is frozen.</b> Every group of keys is cut away, so nothing can move. This is what a vault without a live reserve
          does instead of paying a forger.
        </Notice>
      ) : (
        <>
          <label className="field">
            <span>Amount</span>
            <div className="input-wrap">
              <input
                className="input num"
                inputMode="decimal"
                placeholder="0.0"
                value={amount}
                onChange={(e) => setAmount(e.target.value.replace(",", "."))}
                aria-invalid={amount !== "" && wei === null}
              />
              <span className="suffix">QOR</span>
            </div>
          </label>
          <div className="ap-quick">
            <button type="button" className="btn quiet sm" onClick={() => setAmount(fmtPlain(d.remaining))} disabled={d.remaining === 0n}>
              Today's remaining
            </button>
            <button type="button" className="btn quiet sm" onClick={() => setAmount(fmtPlain(d.balance))} disabled={d.balance === 0n}>
              Everything
            </button>
          </div>
          <label className="field">
            <span>Recipient</span>
            <input
              className="input mono"
              placeholder={me.evm ?? "0x…"}
              value={to}
              onChange={(e) => setTo(e.target.value.trim())}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={recipient !== "" && !isEvmAddress(recipient)}
            />
          </label>
          {!to && me.evm && <p className="hint">Defaults to your connected account.</p>}

          {wei !== null && wei > 0n && (
            <div className={`ap-rule ${above ? "above" : ""}`}>
              <b>{above ? "Above today's limit" : "Within today's limit"}</b>
              <span>
                {above
                  ? `Every live group signs: ${[mainLive && "your QoreX key", reserveLive && "your reserve phrase"].filter(Boolean).join(" and ")}.`
                  : mainLive
                    ? "One live key is enough: your QoreX key."
                    : "One live key is enough: your reserve phrase."}
                {d.mode === 1 && " The main key is cut away, so the reserve carries this vault."}
              </span>
            </div>
          )}

          {useMain && !q.account && (
            <div className="ap-connect-inline">
              <button type="button" className="btn ghost" onClick={connect} disabled={q.connecting || !q.installed}>
                {q.connecting && <span className="spinner" aria-hidden="true" />}
                Connect QoreX
              </button>
              {!q.installed && <span className="hint">QoreX was not found in this browser.</span>}
            </div>
          )}
          {wrongAccount && <p className="hint bad">The connected QoreX account is not this vault's main key, so its signature will not count.</p>}

          {useReserve && (
            <div className="ap-phrase">
              <label className="field">
                <span>Reserve phrase</span>
                <textarea
                  className={`input mono${showPhrase ? "" : " masked"}`}
                  rows={3}
                  value={phrase}
                  onChange={(e) => setPhrase(e.target.value)}
                  spellCheck={false}
                  autoComplete="off"
                  autoCapitalize="none"
                  placeholder="24 words, separated by spaces"
                  aria-invalid={phrase !== "" && !isReservePhrase(phrase)}
                />
              </label>
              <div className="ap-phrase-row">
                <button type="button" className="btn quiet sm" onClick={() => setShowPhrase((s) => !s)}>
                  {showPhrase ? "Hide words" : "Show words"}
                </button>
                {idx.reserve.length > 1 && (
                  <div className="seg" role="group" aria-label="Reserve key to sign with">
                    {idx.reserve.map((r) => (
                      <button key={r.i} type="button" aria-pressed={reserveChoice?.i === r.i} onClick={() => setWhich(r.which!)}>
                        {r.which === "slh256s" ? "SHA2-256s · Native" : "SHA2-128s · EVM"}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <p className="hint">
                Used in this tab to sign, then cleared. It is never stored and never sent; only the signature leaves the page.
              </p>
            </div>
          )}

          {dep.relayer === "offline" && (
            <Notice>
              <b>The relayer is offline.</b> Signed withdrawals are sent through it at <span className="mono">{dep.relayerUrl}</span>.
            </Notice>
          )}

          {tasks.length > 0 && <Progress tasks={tasks} />}
          {error && (
            <Notice tone="err">
              <b>Not sent.</b> {error}
            </Notice>
          )}
          {tx && (
            <div className="txs">
              <TxRow
                tx={tx}
                verdict={tx.status === "success" ? "done" : "refused"}
                verdictText={tx.status === "success" ? "Sent" : "Refused"}
                label={`Withdraw ${amount || ""} QOR to ${short(recipient)}`.replace("  ", " ")}
              />
              {tx.status === "reverted" && explainReason(tx.reason) && (
                <p className="tx-note">The vault refused it: {explainReason(tx.reason)}.</p>
              )}
            </div>
          )}

          <button type="button" className="btn primary ap-submit" disabled={!ready} onClick={submit}>
            {busy && <span className="spinner" aria-hidden="true" />}
            {useMain && useReserve ? "Sign with both and withdraw" : useReserve ? "Sign with the reserve and withdraw" : "Sign and withdraw"}
          </button>
        </>
      )}
    </section>
  );
}

function fmtPlain(wei: bigint): string {
  const s = wei.toString().padStart(19, "0");
  const int = s.slice(0, -18).replace(/^0+(?=\d)/, "");
  const frac = s.slice(-18).replace(/0+$/, "");
  return frac ? `${int}.${frac}` : int;
}
