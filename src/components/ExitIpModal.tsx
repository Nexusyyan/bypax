import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  Check,
  Copy,
  ExternalLink,
  Globe,
  RefreshCw,
} from "lucide-react";
import { api } from "../api/client";
import type { Dict } from "../i18n";
import type { ExitIpProviderId, ExitIpReport } from "../types";
import { DraggableDialog } from "./DraggableDialog";
import { RegionFlag } from "./RegionFlag";

export interface ExitIpModalRequest {
  target: string;
  label?: string;
}

interface ExitIpModalProps {
  open: boolean;
  request: ExitIpModalRequest | null;
  dict: Dict;
  onClose: () => void;
  onCopyText: (text: string) => void;
  onOpenExternalUrl: (url: string) => void;
}

const PROVIDER_OPTIONS: Array<{ id: ExitIpProviderId; label: string }> = [
  { id: "auto", label: "Auto" },
  { id: "ip.sb", label: "ip.sb" },
  { id: "ipwho.is", label: "ipwho.is" },
  { id: "ipinfo.io", label: "ipinfo.io" },
  { id: "cloudflare", label: "Cloudflare" },
];

const EXTERNAL_IP_SITES: Array<{ name: string; url: string; note: string }> = [
  { name: "ip.sb", url: "https://ip.sb", note: "GeoIP & ASN" },
  { name: "ipinfo.io", url: "https://ipinfo.io", note: "ASN & Hosting" },
  { name: "ping0.cc", url: "https://ping0.cc", note: "Risk & Purity" },
  { name: "browserleaks.com", url: "https://browserleaks.com/ip", note: "IP & WebRTC" },
];

export function ExitIpModal({
  open,
  request,
  dict,
  onClose,
  onCopyText,
  onOpenExternalUrl,
}: ExitIpModalProps) {
  const [provider, setProvider] = useState<ExitIpProviderId>("auto");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<ExitIpReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedIp, setCopiedIp] = useState(false);

  const runProbe = useCallback(
    async (target: string, selectedProvider: ExitIpProviderId) => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.probeExitIp(target, selectedProvider);
        setReport(res);
      } catch (err) {
        setReport(null);
        setError(String(err));
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (!open || !request) return;
    setReport(null);
    setError(null);
    setCopiedIp(false);
    void runProbe(request.target, provider);
    // Re-run whenever modal opens with a new target or provider changes.
  }, [open, request, provider, runProbe]);

  const targetTitle =
    request?.label ||
    report?.targetLabel ||
    (request?.target === "direct"
      ? dict.exitIp.targetDirect
      : dict.exitIp.targetActive);

  const locationText = (() => {
    if (!report) return "--";
    const parts = [report.country, report.region, report.city].filter(
      (part, idx, arr): part is string =>
        Boolean(part) && arr.indexOf(part) === idx,
    );
    return parts.length > 0 ? parts.join(" / ") : "--";
  })();

  const handleCopyIp = () => {
    if (!report?.ip) return;
    onCopyText(report.ip);
    setCopiedIp(true);
    window.setTimeout(() => setCopiedIp(false), 1600);
  };

  return (
    <DraggableDialog
      open={open && Boolean(request)}
      onClose={onClose}
      title={dict.exitIp.title}
      subtitle={targetTitle}
      closeLabel={dict.nodes.cancel}
      dragHandleLabel={dict.nodes.dragWindowHint}
      resetPositionLabel={dict.nodes.resetWindowPos}
      widthClass="w-[min(540px,calc(100vw-24px))]"
      footer={
        <>
          <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
            {report ? `${report.provider} \u00b7 ${report.latencyMs} ms` : dict.exitIp.subtitle}
          </span>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={loading || !request}
              onClick={() => request && void runProbe(request.target, provider)}
              className="ui-btn-secondary h-8"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 text-[var(--text-secondary)] ${loading ? "animate-spin" : ""}`}
                strokeWidth={1.6}
              />
              {dict.exitIp.btnRecheck}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="ui-btn-primary h-8"
            >
              {dict.nodes.cancel}
            </button>
          </div>
        </>
      }
    >
      <div className="space-y-4 p-4">
        {/* Provider Selector Bar */}
        <div className="space-y-1.5">
          <div className="text-[11.5px] font-medium text-[var(--text-secondary)]">
            {dict.exitIp.providerLabel}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PROVIDER_OPTIONS.map((opt) => {
              const active = provider === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  disabled={loading}
                  onClick={() => setProvider(opt.id)}
                  className={`rounded-[7px] px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer disabled:opacity-60 ${
                    active
                      ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                      : "border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {opt.id === "auto" ? "Auto" : opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Result Hero Card */}
        {loading ? (
          <div className="flex flex-col items-center justify-center gap-2.5 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-8 text-center">
            <RefreshCw
              className="h-5 w-5 animate-spin text-[var(--accent-focus)]"
              strokeWidth={1.6}
            />
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {dict.exitIp.checking}
            </div>
            <div className="font-mono text-[11px] text-[var(--text-secondary)]">
              {targetTitle}
            </div>
          </div>
        ) : error ? (
          <div
            role="alert"
            className="space-y-2.5 rounded-[12px] border p-4"
            style={{
              borderColor: "var(--danger-border)",
              backgroundColor: "var(--danger-bg)",
            }}
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: "var(--danger-text-on-bg)" }}
                strokeWidth={1.7}
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div
                  className="text-[12.5px] font-semibold"
                  style={{ color: "var(--danger-text-on-bg)" }}
                >
                  {dict.exitIp.failedTitle}
                </div>
                <div className="select-text break-all font-mono text-[11.5px] text-[var(--text-secondary)]">
                  {error}
                </div>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => request && void runProbe(request.target, provider)}
                className="ui-btn-secondary h-7 text-[11.5px]"
              >
                <RefreshCw className="h-3 w-3" strokeWidth={1.6} />
                {dict.exitIp.retry}
              </button>
            </div>
          </div>
        ) : report ? (
          <div className="space-y-3">
            {/* Primary Exit IP Readout */}
            <div className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2.5">
                  {report.countryCode ? (
                    <RegionFlag code={report.countryCode} size="md" />
                  ) : (
                    <Globe
                      className="h-4 w-4 shrink-0 text-[var(--accent-focus)]"
                      strokeWidth={1.6}
                    />
                  )}
                  <span className="select-text truncate font-mono text-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] num-tabular">
                    {report.ip}
                  </span>
                  <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                    {report.ipVersion}
                  </span>
                </div>

                <button
                  type="button"
                  onClick={handleCopyIp}
                  className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
                >
                  {copiedIp ? (
                    <Check
                      className="h-3.5 w-3.5"
                      style={{ color: "var(--success-text)" }}
                      strokeWidth={1.8}
                    />
                  ) : (
                    <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
                  )}
                  {dict.exitIp.btnCopyIp}
                </button>
              </div>

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[12px] text-[var(--text-secondary)]">
                <span className="truncate font-medium text-[var(--text-primary)]">
                  {locationText}
                </span>
                <span
                  className="font-mono text-[11.5px] font-medium num-tabular"
                  style={{ color: "var(--success-text)" }}
                >
                  {report.latencyMs} ms
                </span>
              </div>
            </div>

            {/* Metadata Details Grid */}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {dict.exitIp.fieldAsn}
                </div>
                <div className="mt-0.5 truncate font-mono text-[12px] font-medium text-[var(--text-primary)] num-tabular">
                  {report.asn || "--"}
                </div>
              </div>

              <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {dict.exitIp.fieldIsp}
                </div>
                <div
                  className="mt-0.5 truncate text-[12px] font-medium text-[var(--text-primary)]"
                  title={report.isp || undefined}
                >
                  {report.isp || "--"}
                </div>
              </div>

              <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {dict.exitIp.fieldOrg}
                </div>
                <div
                  className="mt-0.5 truncate text-[12px] font-medium text-[var(--text-primary)]"
                  title={report.organization || undefined}
                >
                  {report.organization || "--"}
                </div>
              </div>

              <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {dict.exitIp.fieldTimezone}
                </div>
                <div className="mt-0.5 truncate font-mono text-[12px] font-medium text-[var(--text-primary)]">
                  {report.timezone || "--"}
                </div>
              </div>
            </div>
          </div>
        ) : null}

        {/* Open External IP Check Websites */}
        <div className="space-y-2 border-t border-[var(--border-hairline)] pt-3">
          <div className="flex flex-wrap items-center justify-between gap-1">
            <span className="text-[11.5px] font-semibold text-[var(--text-primary)]">
              {dict.exitIp.openSiteTitle}
            </span>
            <span className="text-[11px] text-[var(--text-secondary)]">
              {dict.exitIp.openSiteHint}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {EXTERNAL_IP_SITES.map((site) => (
              <button
                key={site.name}
                type="button"
                onClick={() => onOpenExternalUrl(site.url)}
                className="flex flex-col items-start gap-0.5 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-2 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
              >
                <span className="flex w-full items-center justify-between gap-1 font-mono text-[11.5px] font-semibold text-[var(--text-primary)]">
                  <span className="truncate">{site.name}</span>
                  <ExternalLink
                    className="h-3 w-3 shrink-0 text-[var(--text-tertiary)]"
                    strokeWidth={1.6}
                  />
                </span>
                <span className="truncate text-[10.5px] text-[var(--text-secondary)]">
                  {site.note}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </DraggableDialog>
  );
}
