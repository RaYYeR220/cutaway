import { ConnectButton } from "@rainbow-me/rainbowkit";
import { useQuery } from "@tanstack/react-query";
import { Addr } from "../../components/ui";
import { connect, disconnect, useQorex } from "../../lib/account";
import { pqcStatus } from "../../lib/pqc";

/** QoreX (native lane, signs vault actions) next to the template's RainbowKit EVM connection. */
export function AccountPanel() {
  const q = useQorex();
  const status = useQuery({
    queryKey: ["pqc-status", q.account?.qor1],
    enabled: Boolean(q.account),
    queryFn: () => pqcStatus(q.account!.qor1),
    retry: 1,
  });

  return (
    <section className="ap-account" aria-label="Account">
      <div className="ap-acc-main">
        <div className="ap-acc-head">
          <h2>QoreX</h2>
          <span className="hint">signs vault actions with your ML-DSA-87 key</span>
        </div>
        {q.account ? (
          <div className="ap-acc-body">
            <dl className="ap-kv">
              <div>
                <dt>Native</dt>
                <dd>
                  <Addr value={q.account.qor1} link={false} />
                </dd>
              </div>
              <div>
                <dt>EVM</dt>
                <dd>
                  <Addr value={q.account.evm} />
                </dd>
              </div>
              <div>
                <dt>ML-DSA-87 key</dt>
                <dd>
                  {status.isLoading ? (
                    <span className="chip wait">
                      <i />
                      checking
                    </span>
                  ) : status.error ? (
                    <span className="chip">
                      <i />
                      could not read
                    </span>
                  ) : status.data?.found && status.data.possessionProven ? (
                    <span className="chip good">
                      <i />
                      registered, possession proven
                    </span>
                  ) : status.data?.found ? (
                    <span className="chip bad">
                      <i />
                      registered, no proof of possession
                    </span>
                  ) : (
                    <span className="chip bad">
                      <i />
                      not registered
                    </span>
                  )}
                </dd>
              </div>
            </dl>
            {status.data && !(status.data.found && status.data.possessionProven) && (
              <p className="hint">
                A vault only counts an ML-DSA-87 key registered with proof of possession. Register it in QoreX before creating a vault.
              </p>
            )}
            <button type="button" className="btn quiet sm" onClick={disconnect}>
              Disconnect
            </button>
          </div>
        ) : (
          <div className="ap-acc-body">
            <button type="button" className="btn primary" onClick={connect} disabled={q.connecting || !q.installed}>
              {q.connecting && <span className="spinner" aria-hidden="true" />}
              Connect QoreX
            </button>
            {!q.installed && <p className="hint">QoreX was not found in this browser. Install the QoreX extension and reload.</p>}
            {q.error && <p className="hint bad">{q.error}</p>}
          </div>
        )}
      </div>
      <div className="ap-acc-evm">
        <div className="ap-acc-head">
          <h2>EVM wallet</h2>
          <span className="hint">optional, reads the same account</span>
        </div>
        <ConnectButton.Custom>
          {({ account, chain, mounted, openConnectModal, openAccountModal, openChainModal }) => {
            if (!mounted) return <div style={{ height: 34 }} aria-hidden="true" />;
            if (!account || !chain)
              return (
                <button type="button" className="btn ghost sm" onClick={openConnectModal}>
                  Connect an EVM wallet
                </button>
              );
            if (chain.unsupported)
              return (
                <button type="button" className="btn ghost sm" onClick={openChainModal}>
                  Switch to QoreChain testnet
                </button>
              );
            return (
              <div className="ap-evm-acc">
                <button type="button" className="chip good" onClick={openChainModal}>
                  <i />
                  {chain.name}
                </button>
                <button type="button" className="btn ghost sm mono" onClick={openAccountModal}>
                  {account.displayName}
                </button>
              </div>
            );
          }}
        </ConnectButton.Custom>
      </div>
    </section>
  );
}
