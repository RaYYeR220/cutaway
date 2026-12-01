import { useEffect, useState, type ReactNode } from "react";
import type { TxOutcome } from "../lib/api";
import { addressUrl } from "../lib/chain";
import { explainReason, fmtInt, short } from "../lib/format";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const t = setTimeout(() => setDone(false), 1400);
    return () => clearTimeout(t);
  }, [done]);
  return (
    <button
      type="button"
      className="copy-btn"
      data-done={done}
      aria-label={done ? "Copied" : label}
      title={done ? "Copied" : label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
        } catch {
          /* clipboard blocked: nothing to do */
        }
      }}
    >
      {done ? (
        <svg width="13" height="13" viewBox="0 0 14 14" aria-hidden="true">
          <path d="M2.5 7.5l3 3 6-7" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      ) : (
        <svg width="13" height="13" viewBox="0 0 14 14" aria-hidden="true">
          <rect x="4.5" y="4.5" width="7.5" height="7.5" rx="1.6" fill="none" stroke="currentColor" strokeWidth="1.2" />
          <path d="M9.5 2.5H3.6c-.6 0-1.1.5-1.1 1.1v5.9" fill="none" stroke="currentColor" strokeWidth="1.2" />
        </svg>
      )}
    </button>
  );
}

/** An address with an explorer link and a copy button. */
export function Addr({ value, full = false, link = true }: { value: string; full?: boolean; link?: boolean }) {
  const text = full ? value : short(value, 8, 6);
  return (
    <span className="addr">
      {link ? (
        <a href={addressUrl(value)} target="_blank" rel="noreferrer" title={value}>
          {text}
        </a>
      ) : (
        <span title={value}>{text}</span>
      )}
      <CopyButton text={value} label="Copy address" />
    </span>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "err" | "ok"; children: ReactNode }) {
  return (
    <div className={`notice ${tone === "info" ? "" : tone}`} role={tone === "err" ? "alert" : undefined}>
      <i className="glyph" aria-hidden="true" />
      <div>{children}</div>
    </div>
  );
}

export type VerdictKind = "refused" | "done" | "taken" | "locked" | "neutral";

const VERDICT_ICON: Record<VerdictKind, ReactNode> = {
  refused: (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <circle cx="6" cy="6" r="4.6" fill="none" stroke="currentColor" strokeWidth="1.2" />
      <path d="M2.8 9.2l6.4-6.4" stroke="currentColor" strokeWidth="1.2" />
    </svg>
  ),
  done: (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <path d="M2 6.4l2.6 2.6L10 3.4" fill="none" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  ),
  taken: (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <path d="M6 2v7M2.8 6.2L6 9.4l3.2-3.2" fill="none" stroke="currentColor" strokeWidth="1.3" />
    </svg>
  ),
  locked: (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <rect x="2.4" y="5.2" width="7.2" height="5" rx="1" fill="none" stroke="currentColor" strokeWidth="1.2" />
      <path d="M4 5.2V3.8a2 2 0 014 0v1.4" fill="none" stroke="currentColor" strokeWidth="1.2" />
    </svg>
  ),
  neutral: (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <circle cx="6" cy="6" r="2" fill="currentColor" />
    </svg>
  ),
};

export function Verdict({ kind, children }: { kind: VerdictKind; children: ReactNode }) {
  return (
    <span className={`verdict ${kind}`}>
      {VERDICT_ICON[kind]}
      {children}
    </span>
  );
}

/** One transaction: verdict, label, reason, gas, explorer link. */
export function TxRow({ tx, verdict, verdictText, label }: { tx: TxOutcome; verdict: VerdictKind; verdictText: string; label?: string }) {
  const why = explainReason(tx.reason);
  return (
    <div className="tx">
      <Verdict kind={verdict}>{verdictText}</Verdict>
      <div className="tx-label">{label ?? tx.label ?? "Transaction"}</div>
      <div className="tx-gas">{fmtInt(Number(tx.gasUsed))} gas</div>
      <div className="tx-meta">
        {tx.status === "reverted" && (
          <span className="tx-reason">
            {tx.reason ?? "reverted"}
            {why ? `: ${why}` : ""}
          </span>
        )}
        <span>block {tx.block}</span>
        <a href={tx.url} target="_blank" rel="noreferrer" className="ext">
          {short(tx.hash, 10, 6)}
        </a>
      </div>
    </div>
  );
}

/** Milliseconds since `since` (or 0), ticking while `active`. */
export function useElapsed(active: boolean, since?: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [active]);
  return since ? Math.max(0, now - since) : 0;
}
