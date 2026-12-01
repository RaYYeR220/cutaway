import { Link } from "../router";
import { DOCS, REPO } from "../lib/links";
import { EVM_CHAIN_ID, EXPLORER } from "../lib/chain";
import { Mark } from "./Mark";
import "./footer.css";

export function Footer() {
  return (
    <footer className="footer">
      <div className="container footer-in">
        <div className="footer-brand">
          <Link className="brand" to="/" aria-label="Cutaway home">
            <Mark />
            <span>Cutaway</span>
          </Link>
          <p>A reserve parachute for money on QoreChain.</p>
        </div>
        <nav className="footer-cols" aria-label="Footer">
          <div>
            <h2>Product</h2>
            <Link to="/app">Open app</Link>
            <Link to="/app/new">Create a vault</Link>
            <Link to="/drill">Run the drill</Link>
            <Link to="/registry">Break Registry</Link>
          </div>
          <div>
            <h2>Docs</h2>
            <a className="ext" href={REPO} target="_blank" rel="noreferrer">
              Source
            </a>
            <a className="ext" href={DOCS.threatModel} target="_blank" rel="noreferrer">
              Threat model
            </a>
            <a className="ext" href={DOCS.summary} target="_blank" rel="noreferrer">
              Test results
            </a>
          </div>
          <div>
            <h2>Network</h2>
            <span>QoreChain testnet</span>
            <span className="mono">chain id {EVM_CHAIN_ID}</span>
            <a className="ext" href={EXPLORER} target="_blank" rel="noreferrer">
              Explorer
            </a>
          </div>
        </nav>
      </div>
      <div className="container">
        <div className="footer-base">
          <span>MIT licensed. Testnet only, not externally audited.</span>
          <span>Drill keys are public on purpose.</span>
        </div>
      </div>
    </footer>
  );
}
