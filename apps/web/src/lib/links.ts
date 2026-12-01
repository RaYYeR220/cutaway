export const REPO = "https://github.com/RaYYeR220/cutaway";
export const blob = (path: string) => `${REPO}/blob/main/${path}`;
export const tree = (path: string) => `${REPO}/tree/main/${path}`;

export const DOCS = {
  readme: REPO,
  threatModel: blob("docs/THREAT_MODEL.md"),
  notClaimed: `${blob("docs/THREAT_MODEL.md")}#not-claimed`,
  summary: blob("results/summary.json"),
  vault: blob("contracts/src/CutawayVault.sol"),
  registry: blob("contracts/src/BreakRegistry.sol"),
  family: blob("contracts/src/interfaces/ISignatureFamily.sol"),
  keys: blob("packages/sdk/src/keys.ts"),
  drillKeys: blob("packages/sdk/src/drill.ts"),
  drillKit: blob("contracts/src/drill/DrillKit.sol"),
  solidityTests: tree("contracts/test"),
  invariants: blob("contracts/test/AttackerInvariant.t.sol"),
  nativeTests: tree("native/slh-verifier/tests"),
  acvpSolidity: blob("contracts/test/slh/SlhDsaSha2_128s.acvp.t.sol"),
  gasSolidity: blob("contracts/test/slh/SlhDsaSha2_128s.gas.t.sol"),
  slh128s: blob("contracts/src/slh/SlhDsaSha2_128s.sol"),
  nativeVerifier: tree("native/slh-verifier"),
  relayer: blob("services/relayer/src/core.ts"),
};

export const SOURCES = {
  cirg: "https://cirg.org/statements/1",
  qorePqc: "https://docs.qorechain.io/architecture/post-quantum-security",
  nistIr8547: "https://csrc.nist.gov/pubs/ir/8547/ipd",
};
