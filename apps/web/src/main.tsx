import "@rainbow-me/rainbowkit/styles.css";
import "./styles/tokens.css";
import "./styles/base.css";

import { RainbowKitProvider, darkTheme } from "@rainbow-me/rainbowkit";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import React from "react";
import { createRoot } from "react-dom/client";
import { WagmiProvider } from "wagmi";

import { App } from "./App.js";
import { config } from "./wagmi.js";

const queryClient = new QueryClient({
  defaultOptions: { queries: { refetchOnWindowFocus: false } },
});

const theme = darkTheme({
  accentColor: "#c6f03a",
  accentColorForeground: "#0e0f0c",
  borderRadius: "medium",
  overlayBlur: "small",
});
theme.colors.modalBackground = "#161812";
theme.colors.modalBorder = "rgba(236, 235, 226, 0.12)";
theme.colors.connectButtonBackground = "#161812";
theme.fonts.body = '"General Sans", ui-sans-serif, system-ui, sans-serif';

const container = document.getElementById("root");
if (!container) {
  throw new Error("Root element #root not found");
}

createRoot(container).render(
  <React.StrictMode>
    <WagmiProvider config={config}>
      <QueryClientProvider client={queryClient}>
        <RainbowKitProvider theme={theme} modalSize="compact">
          <App />
        </RainbowKitProvider>
      </QueryClientProvider>
    </WagmiProvider>
  </React.StrictMode>,
);
