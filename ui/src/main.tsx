import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary
      onReset={() => {
        try {
          localStorage.removeItem("tl_has_visited");
        } catch {
          // ignore storage restrictions
        }
        window.location.href = "/";
      }}
    >
      <App />
    </ErrorBoundary>
  </StrictMode>
);
