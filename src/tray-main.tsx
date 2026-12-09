import React from "react";
import ReactDOM from "react-dom/client";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { TrayPopup } from "./features/tray/TrayPopup";
import "./index.css";

if (typeof window !== "undefined") {
  window.addEventListener("contextmenu", (event) => {
    event.preventDefault();
  });
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <TrayPopup />
    </ErrorBoundary>
  </React.StrictMode>,
);
