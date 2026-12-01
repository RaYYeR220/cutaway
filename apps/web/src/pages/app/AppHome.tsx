import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import type { Hex } from "viem";
import { CutawayFactoryAbi, CutawayVaultAbi } from "@cutaway/sdk/abi";
import { Notice } from "../../components/ui";
import { useActiveAddress } from "../../lib/account";
import { mainModuleKey, pqcPublicKey } from "../../lib/pqc";
import { isEvmAddress, pub, ZERO_ADDRESS } from "../../lib/chain";
import { useDeployment } from "../../lib/deployment";
import { MODE_TEXT } from "../../lib/families";
import { fmtQor, short } from "../../lib/format";
import { Link, navigate } from "../../router";
import { AccountPanel } from "./AccountPanel";
import "./app.css";

interface VaultRow {
  address: Hex;
  balance: bigint;
  mode: number;
  limit: bigint;
}

export default function AppHome() {
  const dep = useDeployment();
  const factory = dep.addr("CutawayFactory");
  const me = useActiveAddress();
  const [open, setOpen] = useState("");

  const vaults = useQuery({
    queryKey: ["my-vaults", factory, me.evm],
    enabled: Boolean(factory && me.evm),
    retry: 1,
    refetchInterval: 20_000,
    queryFn: async (): Promise<VaultRow[]> => {
      // a vault's main key is the account plus the hash of the ML-DSA-87 key it pinned at creation
      const pk = me.qor1 ? await pqcPublicKey(me.qor1) : null;
      const family = dep.addr("MlDsa87AccountFamily");
      if (!pk || !family) return [];
      const list = (await pub.readContract({
        address: factory!,
        abi: CutawayFactoryAbi,
        functionName: "vaultsByKey",
        args: [family, mainModuleKey(me.evm!, pk)],
      })) as Hex[];
      return Promise.all(
        [...list].reverse().map(async (address) => {
          const [balance, mode, limit] = await Promise.all([
            pub.getBalance({ address }),
            pub.readContract({ address, abi: CutawayVaultAbi, functionName: "mode" }) as Promise<number>,
            pub.readContract({ address, abi: CutawayVaultAbi, functionName: "dailyLimit", args: [ZERO_ADDRESS] }) as Promise<bigint>,
          ]);
          return { address, balance, mode: Number(mode), limit };
        }),
      );
    },
  });

  return (
    <div className="page ap">
      <div className="container">
        <header className="ap-head">
          <div>
            <h1>Your vaults</h1>
            <p className="lede">
              Money in a Cutaway vault answers to your QoreX key and to a reserve phrase on paper. Connect QoreX to see the vaults your key
              belongs to.
            </p>
          </div>
          <Link className="btn primary" to="/app/new">
            Create a vault
          </Link>
        </header>

        <AccountPanel />

        <section className="ap-list" aria-labelledby="vaults-title">
          <div className="ap-list-head">
            <h2 id="vaults-title">Vaults</h2>
            {vaults.isFetching && <span className="spinner" aria-label="Refreshing" />}
          </div>
          {!factory ? (
            <Notice>
              <b>The vault factory is not deployed yet.</b>{" "}
              {dep.relayer === "offline" ? `The relayer at ${dep.relayerUrl} is offline, so addresses are unknown.` : "Vaults appear here once it is on QoreChain testnet."}
            </Notice>
          ) : !me.evm ? (
            <div className="ap-empty">
              <p>Connect QoreX above to list the vaults whose main key is your account.</p>
            </div>
          ) : vaults.isLoading ? (
            <div className="ap-rows" aria-busy="true">
              {[0, 1].map((i) => (
                <div key={i} className="ap-row skeleton" />
              ))}
            </div>
          ) : vaults.error ? (
            <Notice tone="err">
              <b>Could not read your vaults.</b> {(vaults.error as Error).message.split("\n")[0]}
            </Notice>
          ) : vaults.data && vaults.data.length > 0 ? (
            <div className="ap-rows">
              {vaults.data.map((v) => {
                const m = MODE_TEXT[v.mode];
                return (
                  <Link key={v.address} className="ap-row" to={`/app/vault/${v.address}`}>
                    <span className="ap-row-addr mono">{short(v.address, 10, 8)}</span>
                    <span className="ap-row-bal num">
                      {fmtQor(v.balance)} <small>QOR</small>
                    </span>
                    <span className="ap-row-limit">limit {fmtQor(v.limit)} QOR a day</span>
                    <span className={`chip ${m?.tone ?? ""}`}>
                      <i />
                      {m?.label ?? `mode ${v.mode}`}
                    </span>
                  </Link>
                );
              })}
            </div>
          ) : (
            <div className="ap-empty">
              <p>No vaults for this key yet.</p>
              <Link className="btn ghost sm" to="/app/new">
                Create your first vault
              </Link>
            </div>
          )}

          <form
            className="ap-open"
            onSubmit={(e) => {
              e.preventDefault();
              if (isEvmAddress(open)) navigate(`/app/vault/${open.trim()}`);
            }}
          >
            <label className="field">
              <span>Open any vault by address</span>
              <div className="ap-open-row">
                <input
                  className="input mono"
                  placeholder="0x…"
                  value={open}
                  onChange={(e) => setOpen(e.target.value)}
                  spellCheck={false}
                  autoComplete="off"
                />
                <button className="btn ghost" type="submit" disabled={!isEvmAddress(open)}>
                  Open
                </button>
              </div>
            </label>
          </form>
        </section>
      </div>
    </div>
  );
}
