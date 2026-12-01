import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "../router";
import { REPO } from "../lib/links";
import { Mark } from "./Mark";
import "./nav.css";

const LINKS = [
  { to: "/#how", label: "How it works", match: "" },
  { to: "/drill", label: "Drill", match: "/drill" },
  { to: "/registry", label: "Break Registry", match: "/registry" },
  { to: REPO, label: "Docs", match: "" },
];

export function Nav() {
  const { path } = useLocation();
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 8);
    on();
    window.addEventListener("scroll", on, { passive: true });
    return () => window.removeEventListener("scroll", on);
  }, []);

  useEffect(() => setOpen(false), [path]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        btnRef.current?.focus();
      }
    };
    const onDown = (e: PointerEvent) => {
      if (!menuRef.current?.contains(e.target as Node) && !btnRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onDown);
    menuRef.current?.querySelector("a")?.focus();
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onDown);
    };
  }, [open]);

  const inApp = path.startsWith("/app");

  return (
    <header className={`nav${scrolled || open || path !== "/" ? " solid" : ""}`}>
      <div className="nav-in">
        <Link className="brand" to="/" aria-label="Cutaway home">
          <Mark />
          <span>Cutaway</span>
        </Link>
        <nav className="nav-links" aria-label="Primary">
          {LINKS.map((l) => (
            <Link key={l.label} to={l.to} aria-current={l.match && path.startsWith(l.match) ? "page" : undefined}>
              {l.label}
            </Link>
          ))}
        </nav>
        <div className="nav-end">
          <Link className={`btn sm ${inApp ? "ghost" : "primary"} nav-open`} to="/app" aria-current={inApp ? "page" : undefined}>
            Open app
          </Link>
          <button
            ref={btnRef}
            type="button"
            className="nav-menu-btn"
            aria-expanded={open}
            aria-controls="nav-menu"
            aria-label={open ? "Close menu" : "Open menu"}
            onClick={() => setOpen((v) => !v)}
          >
            <span data-open={open} />
          </button>
        </div>
      </div>
      <div id="nav-menu" ref={menuRef} className="nav-sheet" data-open={open} hidden={!open}>
        {LINKS.map((l) => (
          <Link key={l.label} to={l.to}>
            {l.label}
          </Link>
        ))}
        <Link to="/app">Open app</Link>
      </div>
    </header>
  );
}
