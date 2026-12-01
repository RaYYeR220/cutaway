import { lazy, Suspense, useEffect } from "react";
import { Footer } from "./components/Footer";
import { Nav } from "./components/Nav";
import { match, useLocation } from "./router";

// one chunk per route
const Landing = lazy(() => import("./pages/Landing"));
const Drill = lazy(() => import("./pages/Drill"));
const Registry = lazy(() => import("./pages/Registry"));
const AppHome = lazy(() => import("./pages/app/AppHome"));
const NewVault = lazy(() => import("./pages/app/NewVault"));
const VaultPage = lazy(() => import("./pages/app/VaultPage"));
const NotFound = lazy(() => import("./pages/NotFound"));

const TITLES: Record<string, string> = {
  "/": "Cutaway · a reserve parachute for money on QoreChain",
  "/drill": "Run the drill · Cutaway",
  "/registry": "Break Registry · Cutaway",
  "/app": "Your vaults · Cutaway",
  "/app/new": "Create a vault · Cutaway",
};

export function App() {
  const { path } = useLocation();
  const vault = match("/app/vault/:address", path);

  useEffect(() => {
    document.title = TITLES[path] ?? (vault ? "Vault · Cutaway" : "Not found · Cutaway");
  }, [path, vault]);

  let page;
  if (path === "/") page = <Landing />;
  else if (path === "/drill") page = <Drill />;
  else if (path === "/registry") page = <Registry />;
  else if (path === "/app") page = <AppHome />;
  else if (path === "/app/new") page = <NewVault />;
  else if (vault) page = <VaultPage address={vault.address} />;
  else page = <NotFound />;

  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <div className="grain" aria-hidden="true" />
      <Nav />
      <main id="main" tabIndex={-1}>
        <Suspense fallback={<div style={{ minHeight: "100vh" }} />}>{page}</Suspense>
      </main>
      <Footer />
    </>
  );
}
