import { connectorsForWallets } from "@rainbow-me/rainbowkit";
import { injectedWallet } from "@rainbow-me/rainbowkit/wallets";
import { qorechain, qorechainTestnet } from "@qorechain/evm";
import { qorexWallet } from "@qorechain/qorex-rainbowkit";
import type { Chain } from "viem";
import { createConfig, http } from "wagmi";

// QoreX first, then any other injected (EIP-1193) wallet. Neither uses
// WalletConnect, so the project id is only a placeholder unless you add a
// WalletConnect-based wallet.
const connectors = connectorsForWallets(
  [
    {
      groupName: "Recommended",
      wallets: [() => qorexWallet({ pollAccountsOnFocus: true }), injectedWallet],
    },
  ],
  {
    appName: "Cutaway",
    projectId: import.meta.env.VITE_WALLETCONNECT_PROJECT_ID ?? "unused",
  },
);

// @qorechain/evm ships its chain objects typed against an older viem `Chain` (one fewer
// prepareTransactionRequest phase); the runtime objects are the same, so they are widened here.
const testnet = qorechainTestnet as unknown as Chain;
const mainnet = qorechain as unknown as Chain;

// The testnet is listed first, so a fresh connection lands there.
export const config = createConfig({
  chains: [testnet, mainnet],
  connectors,
  transports: {
    [testnet.id]: http(),
    [mainnet.id]: http(),
  },
});

declare module "wagmi" {
  interface Register {
    config: typeof config;
  }
}
