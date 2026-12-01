import { Link } from "../router";

export default function NotFound() {
  return (
    <div className="page container narrow">
      <div className="page-head">
        <h1>Nothing here.</h1>
        <p className="lede">That address is not a page of this app.</p>
      </div>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <Link className="btn primary" to="/">
          Back to the start
        </Link>
        <Link className="btn ghost" to="/drill">
          Run the drill
        </Link>
      </div>
    </div>
  );
}
