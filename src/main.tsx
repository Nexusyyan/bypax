import React, { Suspense, lazy } from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./index.css";

const LazyTrayPopup = lazy(() =>
  import("./features/tray/TrayPopup").then((m) => ({ default: m.TrayPopup })),
);

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return Boolean(
    target.closest(
      'textarea, [contenteditable="true"], input:not([type="checkbox"]):not([type="radio"]):not([type="button"]):not([type="submit"]):not([type="range"])',
    ),
  );
}

if (typeof window !== "undefined") {
  // Suppress WebView2 / browser default right-click menu ("Back / Reload / Save as / Print")
  // across desktop chrome while preserving native cut/copy/paste inside editable inputs and
  // selectable code/log blocks.
  window.addEventListener("contextmenu", (event) => {
    const target = event.target as HTMLElement | null;
    if (target) {
      if (isEditableElement(target)) return;

      const selectedText = window.getSelection()?.toString().trim() ?? "";
      if (selectedText.length > 0 && target.closest(".select-text, pre, code")) {
        return;
      }
    }
    event.preventDefault();
  });

  // Prevent Backspace outside editable fields from triggering native WebView history navigation
  // while leaving event propagation intact for canvas keyboard handlers (e.g. ReactFlow).
  window.addEventListener("keydown", (event) => {
    if (
      event.key === "Backspace" &&
      !event.metaKey &&
      !event.ctrlKey &&
      !event.altKey &&
      !isEditableElement(event.target)
    ) {
      event.preventDefault();
    }
  });
}

const isTrayView =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("view") === "tray";

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      {isTrayView ? (
        <Suspense fallback={null}>
          <LazyTrayPopup />
        </Suspense>
      ) : (
        <App />
      )}
    </ErrorBoundary>
  </React.StrictMode>,
);
