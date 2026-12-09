import { useEffect, useState } from "react";
import AE from "country-flag-icons/string/3x2/AE";
import AR from "country-flag-icons/string/3x2/AR";
import AU from "country-flag-icons/string/3x2/AU";
import BR from "country-flag-icons/string/3x2/BR";
import CA from "country-flag-icons/string/3x2/CA";
import CH from "country-flag-icons/string/3x2/CH";
import CN from "country-flag-icons/string/3x2/CN";
import DE from "country-flag-icons/string/3x2/DE";
import ES from "country-flag-icons/string/3x2/ES";
import FR from "country-flag-icons/string/3x2/FR";
import GB from "country-flag-icons/string/3x2/GB";
import HK from "country-flag-icons/string/3x2/HK";
import ID from "country-flag-icons/string/3x2/ID";
import IN from "country-flag-icons/string/3x2/IN";
import IT from "country-flag-icons/string/3x2/IT";
import JP from "country-flag-icons/string/3x2/JP";
import KR from "country-flag-icons/string/3x2/KR";
import MY from "country-flag-icons/string/3x2/MY";
import NL from "country-flag-icons/string/3x2/NL";
import PH from "country-flag-icons/string/3x2/PH";
import PL from "country-flag-icons/string/3x2/PL";
import RU from "country-flag-icons/string/3x2/RU";
import SE from "country-flag-icons/string/3x2/SE";
import SG from "country-flag-icons/string/3x2/SG";
import TH from "country-flag-icons/string/3x2/TH";
import TR from "country-flag-icons/string/3x2/TR";
import TW from "country-flag-icons/string/3x2/TW";
import US from "country-flag-icons/string/3x2/US";
import VN from "country-flag-icons/string/3x2/VN";

// Eagerly bundle only ~29 standalone SVG strings (~25 KB total) so initial JS stays lean
// and each flag renders as a single <img> node instead of dozens of inline SVG paths.
const COMMON_SVG_STRINGS: Record<string, string> = {
  AE,
  AR,
  AU,
  BR,
  CA,
  CH,
  CN,
  DE,
  ES,
  FR,
  GB,
  HK,
  ID,
  IN,
  IT,
  JP,
  KR,
  MY,
  NL,
  PH,
  PL,
  RU,
  SE,
  SG,
  TH,
  TR,
  TW,
  US,
  VN,
};

const DATA_URL_CACHE = new Map<string, string>();

function svgToDataUrl(code: string, svg: string): string {
  const cached = DATA_URL_CACHE.get(code);
  if (cached) return cached;
  const encoded = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  DATA_URL_CACHE.set(code, encoded);
  return encoded;
}

let extendedSvgMap: Record<string, string | undefined> | null = null;
let extendedSvgPromise: Promise<Record<string, string | undefined>> | null = null;

function loadExtendedFlags(): Promise<Record<string, string | undefined>> {
  if (extendedSvgMap) return Promise.resolve(extendedSvgMap);
  if (!extendedSvgPromise) {
    extendedSvgPromise = import("country-flag-icons/string/3x2").then((mod) => {
      extendedSvgMap = mod as unknown as Record<string, string | undefined>;
      return extendedSvgMap;
    });
  }
  return extendedSvgPromise;
}

const REGIONAL_INDICATOR_RE = /[\u{1F1E6}-\u{1F1FF}]{2}/gu;

/**
 * Extracts ISO alpha-2 country code from any Unicode Regional Indicator flag pair
 * (e.g. US, JP, HK, AU) and strips broken Windows flag glyph pairs from display text.
 */
export function parseFlagText(
  text: string,
  fallbackRegion?: string | null
): { isoCode: string | null; cleanText: string } {
  let detected: string | null = null;
  const matches = text.match(REGIONAL_INDICATOR_RE);
  if (matches && matches.length > 0) {
    const first = Array.from(matches[0]);
    if (first.length === 2) {
      const c1 = first[0].codePointAt(0);
      const c2 = first[1].codePointAt(0);
      if (c1 !== undefined && c2 !== undefined) {
        detected = String.fromCharCode(c1 - 0x1f1e6 + 65, c2 - 0x1f1e6 + 65);
      }
    }
  }
  const cleanText = text
    .replace(REGIONAL_INDICATOR_RE, "")
    .replace(/\s{2,}/g, " ")
    .trim();

  const isoCode = normalizeIsoCode(detected ?? fallbackRegion);
  return {
    isoCode,
    cleanText: cleanText || text.trim(),
  };
}

export function normalizeIsoCode(raw?: string | null): string | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase();
  if (!upper || upper === "OTHER" || upper === "ALL") return null;
  const mapped = upper === "UK" ? "GB" : upper;
  if (/^[A-Z]{2}$/.test(mapped)) {
    return mapped;
  }
  return null;
}

interface RegionFlagProps {
  code?: string | null;
  size?: "xs" | "sm" | "md";
  className?: string;
}

export function RegionFlag({ code, size = "md", className = "" }: RegionFlagProps) {
  const iso = normalizeIsoCode(code);
  const commonSvg = iso ? COMMON_SVG_STRINGS[iso] : undefined;
  const cachedExtended = iso && !commonSvg ? extendedSvgMap?.[iso] : undefined;
  const [lazySvg, setLazySvg] = useState<string | undefined>(() => cachedExtended);

  useEffect(() => {
    if (!iso || commonSvg) {
      setLazySvg(undefined);
      return;
    }
    if (extendedSvgMap) {
      setLazySvg(extendedSvgMap[iso]);
      return;
    }
    let alive = true;
    void loadExtendedFlags()
      .then((map) => {
        if (alive) {
          setLazySvg(map[iso]);
        }
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [iso, commonSvg]);

  if (!iso) return null;

  const sizeClass =
    size === "xs"
      ? "h-[10px] w-[15px]"
      : size === "sm"
        ? "h-[11px] w-[16px]"
        : "h-[12px] w-[18px]";

  const rawSvg = commonSvg ?? lazySvg;
  if (rawSvg) {
    return (
      <span
        aria-hidden="true"
        className={`inline-flex shrink-0 items-center justify-center overflow-hidden rounded-[2px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] ${sizeClass} ${className}`}
      >
        <img
          src={svgToDataUrl(iso, rawSvg)}
          alt=""
          draggable={false}
          className="h-full w-full object-cover"
        />
      </span>
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center rounded-[3px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 font-mono text-[11px] leading-none text-[var(--text-secondary)] ${className}`}
    >
      {iso}
    </span>
  );
}

interface NodeLabelProps {
  remark: string;
  region?: string | null;
  size?: "xs" | "sm" | "md";
  className?: string;
}

export function NodeLabel({
  remark,
  region,
  size = "md",
  className = "",
}: NodeLabelProps) {
  const { isoCode, cleanText } = parseFlagText(remark, region);
  return (
    <span className={`inline-flex max-w-full min-w-0 items-center gap-1.5 ${className}`}>
      {isoCode && <RegionFlag code={isoCode} size={size} />}
      <span className="min-w-0 truncate">{cleanText}</span>
    </span>
  );
}
