/**
 * Where the contracts live. The relayer's /api/config is the source; a deployments/diana.json
 * present at build time is the fallback, so read-only pages keep working while the relayer is down.
 */
import { useQuery } from "@tanstack/react-query";
import type { Hex } from "viem";
import { api, RELAYER } from "./api";

type Deployments = { contracts: Record<string, { address: Hex; tx?: Hex }>; nativeVerifier?: string };

const bakedFiles = import.meta.glob<Deployments>("../../../../deployments/diana.json", { eager: true, import: "default" });
const baked: Deployments | undefined = Object.values(bakedFiles)[0];

export type ContractName =
  | "MlDsa87Family"
  | "MlDsa87AccountFamily"
  | "Secp256k1Family"
  | "SlhDsaSha2_128sFamily"
  | "SlhDsaSha2_256sNativeFamily"
  | "BreakRegistry"
  | "CutawayFactory"
  | "DrillKit"
  | "CutawayRouter";

export interface Deployment {
  /** Still asking the relayer. */
  loading: boolean;
  relayer: "checking" | "online" | "offline";
  relayerUrl: string;
  /** Contract addresses, or null while nothing is deployed (or known). */
  contracts: Partial<Record<ContractName, Hex>> | null;
  nativeReady: boolean;
  relayerAddress?: Hex;
  addr: (name: ContractName) => Hex | undefined;
  /** Contract name for an address (family lookup for vault modules). */
  nameOf: (address: string) => ContractName | undefined;
}

function flatten(c: Record<string, { address: Hex }> | undefined): Partial<Record<ContractName, Hex>> | null {
  if (!c) return null;
  const out: Partial<Record<ContractName, Hex>> = {};
  for (const [k, v] of Object.entries(c)) if (v?.address) out[k as ContractName] = v.address;
  return Object.keys(out).length ? out : null;
}

export function useDeployment(): Deployment {
  const q = useQuery({
    queryKey: ["relayer-config", RELAYER],
    queryFn: api.config,
    retry: 1,
    retryDelay: 1200,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });
  const contracts = flatten(q.data?.contracts) ?? flatten(baked?.contracts);
  const relayer = q.isLoading ? "checking" : q.data ? "online" : "offline";
  return {
    loading: q.isLoading,
    relayer,
    relayerUrl: RELAYER,
    contracts,
    nativeReady: Boolean(q.data?.nativeReady),
    relayerAddress: q.data?.relayer,
    addr: (name) => contracts?.[name],
    nameOf: (address) => {
      if (!contracts) return undefined;
      const a = address.toLowerCase();
      return (Object.keys(contracts) as ContractName[]).find((k) => contracts[k]?.toLowerCase() === a);
    },
  };
}
