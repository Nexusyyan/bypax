import React from "react";
import { AlertTriangle, Check, Copy, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  errorStack: string;
  copied: boolean;
}

function isZhLocale(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const param = new URLSearchParams(window.location.search).get("lang");
    if (param === "zh" || param === "zh-CN") return true;
    if (param === "en") return false;
    const stored = window.localStorage.getItem("bypax-locale");
    if (stored === "zh-CN") return true;
    if (stored === "en") return false;
    return navigator.language.toLowerCase().startsWith("zh");
  } catch {
    return false;
  }
}

export class ErrorBoundary extends React.Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: "",
      errorStack: "",
      copied: false,
    };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      errorMessage: error?.message || String(error),
      errorStack: error?.stack || "",
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error("[Bypax ErrorBoundary]", error, info.componentStack);
    const details = [
      error?.message || String(error),
      error?.stack || "",
      info.componentStack || "",
    ]
      .filter(Boolean)
      .join("\n\n");
    this.setState({ errorStack: details });
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  private handleResetCanvasAndReload = (): void => {
    try {
      window.localStorage.removeItem("bypax-routing-flow-layout-v1");
      window.localStorage.removeItem("bypax-routing-flow-pinned-v1");
      window.localStorage.removeItem("bypax-routing-flow-hidden-defaults-v1");
    } catch {
      // ignore storage errors
    }
    window.location.reload();
  };

  private handleCopy = async (): Promise<void> => {
    const payload = [this.state.errorMessage, this.state.errorStack]
      .filter(Boolean)
      .join("\n\n");
    try {
      await navigator.clipboard.writeText(payload);
      this.setState({ copied: true });
      window.setTimeout(() => this.setState({ copied: false }), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const zh = isZhLocale();
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-[var(--bg-chrome)] p-6 text-[var(--text-primary)]">
        <div className="ui-card w-full max-w-lg space-y-4 p-5">
          <div className="flex items-start gap-3">
            <span
              className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border"
              style={{
                borderColor: "var(--danger-border)",
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-text-on-bg)",
              }}
            >
              <AlertTriangle className="h-4 w-4" strokeWidth={1.7} />
            </span>
            <div className="min-w-0 flex-1 space-y-1">
              <h1 className="text-[15px] font-semibold text-[var(--text-primary)]">
                {zh ? "\u754c\u9762\u6e32\u67d3\u53d1\u751f\u5f02\u5e38" : "Interface Render Error"}
              </h1>
              <p className="text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
                {zh
                  ? "\u540e\u53f0\u4ee3\u7406\u5185\u6838\u4ecd\u5728\u6b63\u5e38\u8fd0\u884c\u3002\u60a8\u53ef\u4ee5\u91cd\u65b0\u52a0\u8f7d\u754c\u9762\u6216\u91cd\u7f6e\u753b\u5e03\u5e03\u5c40\u540e\u6062\u590d\u3002"
                  : "Your background proxy engine is unaffected. Reload the interface or reset canvas layout to recover."}
              </p>
            </div>
          </div>

          {this.state.errorMessage && (
            <pre className="select-text max-h-40 overflow-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)] whitespace-pre-wrap break-all">
              {this.state.errorMessage}
              {this.state.errorStack && this.state.errorStack !== this.state.errorMessage
                ? `\n\n${this.state.errorStack}`
                : ""}
            </pre>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <button
              type="button"
              onClick={() => void this.handleCopy()}
              className="ui-btn-ghost h-8 text-[12px]"
            >
              {this.state.copied ? (
                <Check className="h-3.5 w-3.5" style={{ color: "var(--success-text)" }} strokeWidth={1.8} />
              ) : (
                <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
              )}
              {this.state.copied
                ? zh
                  ? "\u5df2\u590d\u5236\u8be6\u60c5"
                  : "Copied Details"
                : zh
                  ? "\u590d\u5236\u9519\u8bef\u8be6\u60c5"
                  : "Copy Error Details"}
            </button>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={this.handleResetCanvasAndReload}
                className="ui-btn-secondary h-8 text-[12px]"
              >
                {zh ? "\u91cd\u7f6e\u753b\u5e03\u5e76\u91cd\u8f7d" : "Reset Canvas & Reload"}
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="ui-btn-primary h-8 text-[12px]"
              >
                <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.6} />
                {zh ? "\u91cd\u65b0\u52a0\u8f7d\u754c\u9762" : "Reload Interface"}
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }
}
