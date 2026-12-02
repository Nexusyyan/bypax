import { useState, type FormEvent } from "react";
import { AlertCircle, Eye, EyeOff, KeyRound, Lock, Terminal } from "lucide-react";
import { api } from "../api/client";
import type { Dict } from "../i18n";
import { BrandLogo } from "./BrandLogo";

interface WebAuthModalProps {
  dict: Dict;
  onAuthenticated: () => void;
}

export function WebAuthModal({ dict, onAuthenticated }: WebAuthModalProps) {
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [remember, setRemember] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = token.trim();
    if (!cleaned || verifying) return;
    setVerifying(true);
    setError(null);
    try {
      const ok = await api.verifyWebAuth(cleaned);
      if (!ok) {
        setError(dict.webAuth.invalidToken);
        return;
      }
      api.setWebToken(cleaned, remember);
      onAuthenticated();
    } catch {
      setError(dict.webAuth.invalidToken);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="flex min-h-screen w-screen items-center justify-center bg-[var(--bg-chrome)] px-4 py-8">
      <div className="ui-card w-full max-w-[400px] overflow-hidden shadow-[var(--shadow-popover)]">
        <div className="flex flex-col items-center gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-6 py-6 text-center">
          <div className="flex h-[56px] w-[56px] items-center justify-center rounded-[14px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] shadow-[var(--shadow-card)]">
            <BrandLogo variant="color" className="h-[52px] w-[52px]" />
          </div>
          <div className="space-y-1">
            <h1 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
              {dict.webAuth.title}
            </h1>
            <p className="text-[12px] leading-relaxed text-[var(--text-secondary)]">
              {dict.webAuth.subtitle}
            </p>
          </div>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-6">
          <div className="space-y-1.5">
            <label
              htmlFor="bypax-api-token"
              className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-primary)]"
            >
              <KeyRound className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              {dict.webAuth.tokenLabel}
            </label>
            <div className="relative">
              <input
                id="bypax-api-token"
                type={showToken ? "text" : "password"}
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                  if (error) setError(null);
                }}
                placeholder={dict.webAuth.tokenPlaceholder}
                autoComplete="current-password"
                autoFocus
                className="ui-input h-9 w-full pr-9 pl-3 font-mono text-[12px]"
              />
              <button
                type="button"
                onClick={() => setShowToken((v) => !v)}
                aria-label={showToken ? "Hide token" : "Show token"}
                className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showToken ? (
                  <EyeOff className="h-3.5 w-3.5" strokeWidth={1.6} />
                ) : (
                  <Eye className="h-3.5 w-3.5" strokeWidth={1.6} />
                )}
              </button>
            </div>
          </div>

          <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)] select-none cursor-pointer">
            <input
              type="checkbox"
              checked={remember}
              onChange={(e) => setRemember(e.target.checked)}
              className="h-3.5 w-3.5 rounded border border-[var(--border-strong)] accent-[var(--accent-focus)]"
            />
            <span>{dict.webAuth.remember}</span>
          </label>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-[8px] border px-3 py-2 text-[11.5px]"
              style={{
                borderColor: "var(--danger-border)",
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-text-on-bg)",
              }}
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={!token.trim() || verifying}
            className="ui-btn-primary h-9 w-full justify-center text-[12.5px] disabled:opacity-50"
          >
            <Lock className="h-3.5 w-3.5" strokeWidth={1.6} />
            {verifying ? dict.webAuth.verifying : dict.webAuth.submit}
          </button>

          <div className="flex items-center justify-between gap-2 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2 text-[11px] text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1.5 shrink-0">
              <Terminal className="h-3 w-3" strokeWidth={1.5} />
              {dict.webAuth.hintLabel}
            </span>
            <code className="truncate font-mono text-[11px] text-[var(--text-primary)] select-all">
              {dict.webAuth.hintCommand}
            </code>
          </div>
        </form>
      </div>
    </div>
  );
}
