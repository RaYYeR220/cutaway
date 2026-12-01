/**
 * A small history router: four top-level routes do not need a dependency.
 * `navigate` pushes a URL, `useLocation` re-renders on any change, `Link` keeps normal link
 * behaviour for modified clicks and external URLs.
 */
import { useEffect, useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent } from "react";

const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

function subscribe(l: () => void) {
  listeners.add(l);
  window.addEventListener("popstate", l);
  return () => {
    listeners.delete(l);
    window.removeEventListener("popstate", l);
  };
}

const snapshot = () => window.location.pathname + window.location.search + window.location.hash;

export function navigate(to: string, opts: { replace?: boolean } = {}) {
  if (to === snapshot()) {
    scrollToHash(new URL(to, window.location.href).hash, true);
    return;
  }
  const prevPath = window.location.pathname;
  window.history[opts.replace ? "replaceState" : "pushState"](null, "", to);
  emit();
  const url = new URL(to, window.location.href);
  if (url.hash) {
    // wait for the new route to render before scrolling to its anchor
    requestAnimationFrame(() => requestAnimationFrame(() => scrollToHash(url.hash, true)));
  } else if (url.pathname !== prevPath) {
    window.scrollTo({ top: 0 });
  }
}

function scrollToHash(hash: string, smooth: boolean) {
  if (!hash) return;
  const el = document.getElementById(decodeURIComponent(hash.slice(1)));
  if (!el) return;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.scrollIntoView({ behavior: smooth && !reduce ? "smooth" : "auto", block: "start" });
}

export interface Loc {
  path: string;
  search: URLSearchParams;
  hash: string;
}

export function useLocation(): Loc {
  const s = useSyncExternalStore(subscribe, snapshot, snapshot);
  const url = new URL(s, "http://x");
  return { path: url.pathname.replace(/\/+$/, "") || "/", search: url.searchParams, hash: url.hash };
}

/** Scrolls to the URL hash once after the first render of a page (deep links like /#how). */
export function useInitialHash() {
  useEffect(() => {
    if (window.location.hash) requestAnimationFrame(() => scrollToHash(window.location.hash, false));
  }, []);
}

export function match(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split("/").filter(Boolean);
  const s = path.split("/").filter(Boolean);
  if (p.length !== s.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    if (p[i].startsWith(":")) params[p[i].slice(1)] = decodeURIComponent(s[i]);
    else if (p[i] !== s[i]) return null;
  }
  return params;
}

const isExternal = (to: string) => /^[a-z]+:/i.test(to) || to.startsWith("//");

export function Link({ to, onClick, ...rest }: { to: string } & AnchorHTMLAttributes<HTMLAnchorElement>) {
  const external = isExternal(to);
  const handle = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || external) return;
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    if (rest.target && rest.target !== "_self") return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a
      href={to}
      onClick={handle}
      {...(external && !rest.target ? { target: "_blank", rel: "noreferrer noopener" } : {})}
      {...rest}
    />
  );
}
