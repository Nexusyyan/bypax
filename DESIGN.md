---
version: alpha
name: Bypax Studio Slate
description: Cool-neutral Studio Slate desktop design system for Bypax (Light and Dark themes, L-shaped chrome geometry, tabular telemetry typography, and Rainbow Overpass X brand mark).
colors:
  primary: "#0F172A"
  on-primary: "#FFFFFF"
  secondary: "#475569"
  tertiary: "#64748B"
  neutral: "#F6F7F9"
  accent-focus: "#0284C7"
  success: "#15803D"
  warning: "#B45309"
  error: "#DC2626"
  light:
    bg-chrome: "#F6F7F9"
    bg-canvas: "#FFFFFF"
    bg-surface: "#FFFFFF"
    bg-subtle: "#F8FAFC"
    bg-track: "#E2E8F0"
    border-hairline: "rgba(15, 23, 42, 0.07)"
    border-strong: "rgba(15, 23, 42, 0.12)"
    border-focus: "#0284C7"
    text-primary: "#0F172A"
    text-secondary: "#475569"
    text-tertiary: "#64748B"
    accent-primary: "#0F172A"
    accent-primary-hover: "#1E293B"
    accent-primary-fg: "#FFFFFF"
    accent-focus: "#0284C7"
    accent-soft: "rgba(2, 132, 199, 0.08)"
    success-text: "#15803D"
    success-dot: "#10B981"
    success-bg: "#F0FDF4"
    warning-text: "#B45309"
    warning-dot: "#F59E0B"
    warning-bg: "#FFFBEB"
    danger-text: "#DC2626"
    danger-text-on-bg: "#B91C1C"
    danger-dot: "#EF4444"
    danger-bg: "#FEF2F2"
    latency-fast: "#15803D"
    latency-ok: "#A16207"
    latency-slow: "#C2410C"
    latency-bad: "#DC2626"
  dark:
    bg-chrome: "#0B1120"
    bg-canvas: "#0D1117"
    bg-surface: "#161B22"
    bg-subtle: "#1C2128"
    bg-track: "#21262D"
    border-hairline: "rgba(240, 246, 252, 0.08)"
    border-strong: "rgba(240, 246, 252, 0.14)"
    border-focus: "#38BDF8"
    text-primary: "#E6EDF3"
    text-secondary: "#8B949E"
    text-tertiary: "#848D97"
    accent-primary: "#E6EDF3"
    accent-primary-hover: "#F0F6FC"
    accent-primary-fg: "#0D1117"
    accent-focus: "#38BDF8"
    accent-soft: "rgba(56, 189, 248, 0.12)"
    success-text: "#3FB950"
    success-dot: "#3FB950"
    success-bg: "rgba(63, 185, 80, 0.12)"
    warning-text: "#D29922"
    warning-dot: "#D29922"
    warning-bg: "rgba(210, 153, 34, 0.10)"
    danger-text: "#F85149"
    danger-text-on-bg: "#FF7B72"
    danger-dot: "#F85149"
    danger-bg: "rgba(248, 81, 73, 0.12)"
    latency-fast: "#3FB950"
    latency-ok: "#D29922"
    latency-slow: "#F0883E"
    latency-bad: "#F85149"
typography:
  page-title:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: -0.015em
  dialog-title:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.35
  section-heading:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 1.4
  body-md:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.5
  control-label:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 12.5px
    fontWeight: 500
    lineHeight: 1.4
  meta-caption:
    fontFamily: "Segoe UI Variable Text, -apple-system, BlinkMacSystemFont, SF Pro Text, PingFang SC, Microsoft YaHei UI, system-ui, sans-serif"
    fontSize: 11.5px
    fontWeight: 400
    lineHeight: 1.4
  mono-telemetry:
    fontFamily: "Cascadia Mono, SF Mono, ui-monospace, Menlo, Consolas, monospace"
    fontSize: 11.5px
    fontWeight: 500
    lineHeight: 1.4
rounded:
  xs: 6px
  sm: 9px
  md: 10px
  lg: 14px
  xl: 16px
  dialog: 18px
  full: 9999px
spacing:
  base: 8px
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  titlebar-height: 44px
  sidebar-full: 212px
  sidebar-compact: 188px
  sidebar-rail: 64px
  tray-width: 304px
  tray-height: 456px
motion:
  segmented-thumb:
    duration: 200ms
    delay: 0ms
    timingFunction: "cubic-bezier(0.34, 1.25, 0.64, 1)"
  row-action-reveal:
    duration: 150ms
    delay: 0ms
    timingFunction: "ease-out"
  reduced-motion:
    duration: 1ms
    delay: 0ms
    timingFunction: "linear"
components:
  button-primary:
    backgroundColor: "{colors.light.accent-primary}"
    textColor: "{colors.light.accent-primary-fg}"
    rounded: "{rounded.sm}"
    padding: 10px
  card-surface:
    backgroundColor: "{colors.light.bg-surface}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.lg}"
    padding: 16px
  tray-popover:
    backgroundColor: "{colors.light.bg-surface}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.xl}"
    width: 304px
    height: 456px
  modal-dialog:
    backgroundColor: "{colors.light.bg-surface}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.dialog}"
    padding: 20px
---

# Bypax Design System (Track 2 -- Studio Slate)

> Status: LOCKED for Phase 3 implementation and Gate A/B/C acceptance.
> Visual Direction: **Track 2 -- Studio Slate** (Cool-Neutral Apple/Slate Canvas + Full-Rainbow Overpass X Brand Mark).
> Interaction Heritage: Desktop-converged friendly radii (`6px-18px`), restrained spring segmented sliders, hover-reveal row actions, and elevated active navigation cards -- without warm color temperature.

---

## 1. Visual Direction & Architectural Thesis

- **Personality:** Calm Precision & Daily-Driver Clarity ("Arc tactile craft, Apple/Slate temperature").
- **Color Temperature:** Strictly cool-neutral Slate canvas (`#F6F7F9` / `#FFFFFF` / `#0F172A` Light; `#0B1120` / `#0D1117` / `#161B22` Dark). The full-color Bypax Rainbow Overpass X is the sole high-chroma focal accent; all UI chrome stays cool-neutral so the entire warm spectrum (`amber`, `orange`, `red`) remains uncontested for latency tiers, warnings, HVCI recovery banners, and `Reject` rules.
- **L-Shaped Chrome Geometry:** Continuous `--bg-chrome` frameless TitleBar (`44px`) and responsive Sidebar cradling an inset `--bg-canvas` workspace with `border-top-left-radius: 14px` and a mandatory `1px solid var(--border-hairline)` top and left border.
- **Zero-Jargon Product Language:** User-facing copy never mentions `sing-box`, `portline`, `bypath`, `WFP`, `auth_user`, or `macOS Network Extension`. Technical engine labels appear strictly as secondary monospace metadata (`WinDivert . Zero-TUN` on Windows, `utun . Path Routing` on macOS).

---

## 2. Brand Identity & Synced Asset Pipeline

- **Product Identifiers:** `Bypax`, bundle ID `com.bypax.desktop`, binaries `bypax` / `bypax-cli` / `bypax-service`, portable data dir `bypax-data/`, localStorage prefix `bypax-*`, GitHub repo `github.com/nexusyyan/bypax`.
- **Master Emblem Specification:**
  - **Variant:** **Variant A (`full-rainbow` -- Full-Rainbow Overpass X)**, `saturation = 105%`, `hueShift = 0deg`, `gap = standard` (`appMaskPad = 34`, knockout width `176px`; tray physical cut `trayCutT = 0.60`).
  - **Base Tile:** Ceramic-white macOS G2 continuous-curvature squircle (`824x824` centered inside `1024x1024`, ~10% safe margin):
    `M 512 100 L 702 100 C 842 100 924 182 924 322 L 924 702 C 924 842 842 924 702 924 L 322 924 C 182 924 100 842 100 702 L 100 322 C 100 182 182 100 322 100 Z`.
  - **Overpass Ribbons:** `stroke-width="108"`, `stroke-linecap="round"`, meeting at `(512, 512)` at 90 degrees:
    - Lower: `M 318 346 C 390 346 446 446 512 512 C 578 578 634 678 706 678`
    - Upper: `M 318 678 C 390 678 446 578 512 512 C 578 446 634 346 706 346`
  - **24x24 Monochrome Tray Glyph (`bypax-tray.svg`):** De Casteljau cubic Bezier physical split on the lower ribbon (`trayCutT = 0.60`), `stroke="currentColor"`, `stroke-linecap="round"`, lower `stroke-width="2.65"`, upper `stroke-width="2.75"`, ZERO `<mask>`, ZERO `<filter>`.
- **Mandatory Placement Rule (`< 48px` vs `>= 48px`):**
  - **In-app `< 48px` (TitleBar, Tray Popover header):** MUST use monochrome `bypax-tray.svg` geometry (`<BrandLogo variant="monochrome" />`). In TitleBar, render an `18px` monochrome Overpass X inside a `26x26px` neutral tile (`border-radius: 8px`, `--bg-surface`, `1px solid var(--border-hairline)`, subtle `--shadow-sm`). Never render the blurred rainbow squircle at `< 48px` inside the app chrome.
  - **OS System Tray (`tray-color*.png`):** Uses the transparent-background **Full-Rainbow Overpass X** (`44x44 @2x` on macOS with `icon_as_template = false`; `32x32` on Windows/Linux) with transparent-knockout emerald (`active`) and amber (`warn`) corner dots so it remains vibrant and crisp on both dark and light OS menu bars/taskbars.
  - **`>= 48px` (Settings About card, Nodes empty state, Onboarding) & OS Icons:** Render the full-color Overpass X squircle (`<BrandLogo variant="color" />`, pure-vector 0-filter mode in-app).
- **Hybrid Icon Rasterization Rule:**
  - `16px`, `24px`, `32px` layers and `public/favicon.svg` use a **small-size pure-vector optical master** (`0` filters, ~92% squircle fill `40..984`, ~1.3x bolder ribbon stroke `142` spanning `244..780`, crisp `#CBD5E1` rim) so the Overpass X stays unmistakable on Windows 11 Light/Dark taskbars and browser tabs.
  - `48px` and `64px` raster layers use the standard 10% safe-margin **pure-vector 0-filter engine** so medium icons stay razor-sharp.
  - `128px`, `256px`, `512px`, `1024px` OS icon layers (`.ico` high-res layers, `.icns` `ic07/ic08/ic13/ic09/ic14/ic10`, `128x128.png`, `128x128@2x.png`, `icon.png`) use the **high-fidelity liquid mesh engine** (`assets/bypax-logo-mesh.svg`).

### Synced Asset Manifest (Generated by `scripts/generate-bypax-assets.mjs`)

| Asset Path | Format & Spec | Role |
| :--- | :--- | :--- |
| `scripts/generate-bypax-assets.mjs` | Pure 7-bit ASCII Node ESM (zero Python deps) | Deterministic generator for all SVGs, PNGs, `.ico`, `.icns` |
| `src-tauri/icons/bypax-logo.svg` | `1024x1024` pure-vector (`0` filters) | Authoritative vector master |
| `assets/bypax-logo-mesh.svg` | `1024x1024` liquid gaussian mesh | High-res raster reference archive |
| `src-tauri/icons/bypax-tray.svg` | `24x24` `currentColor` De Casteljau split | Monochrome tray & `< 48px` glyph source |
| `src-tauri/icons/icon.ico` | Hybrid 16/24/32/48/64 (vector BMP) + 128/256 (mesh PNG) | Windows executable & taskbar icon |
| `src-tauri/icons/icon.icns` | Hybrid `icp4..ic12` (vector) + `ic07..ic10` (mesh) | macOS `.app` & `.dmg` bundle icon |
| `src-tauri/icons/{32x32,64x64,128x128,128x128@2x,icon}.png` | 32/64 vector, 128/256/1024 mesh | Tauri window & bundle PNG set |
| `src-tauri/icons/tray-color{,-2x}{,-active,-warn}.png` | 44px @2x macOS / 32px Win & Linux transparent rainbow X + knockout status dot | Cross-platform full-color tray icon states |
| `public/favicon.svg` | Pure-vector shadow-free squircle | WebView / browser preview favicon |
| `assets/bypax-banner-{light,dark}.svg` | `1200x300` transparent bg + 5 badges | GitHub README `<picture>` adaptive banners |
| `assets/bypax-social-preview.{svg,png}` | `1280x640` dark aurora + 48px grid + `github.com/nexusyyan/bypax` | GitHub repository social share card |
| `src/components/BrandLogo.tsx` | `variant="monochrome" \| "color"` | Sole React component permitted to contain Logo rainbow hex |

---

## 3. Canonical Color Tokens (`src/styles/tokens.css` & `src/index.css`)

All React components MUST consume semantic CSS variables (`var(--*)`). Hardcoded hex/rgb colors inside feature or UI components are prohibited (see Section 8).

### 3.1 Light Theme (`:root`)

```css
/* Surfaces */
--bg-chrome: #F6F7F9;              /* L-shaped TitleBar + Sidebar */
--bg-sidebar: #F6F7F9;             /* Alias of --bg-chrome */
--bg-canvas: #FFFFFF;              /* Inset workspace canvas (14px top-left radius + 1px hairline) */
--bg-surface: #FFFFFF;             /* Cards, table cards, popovers, dialogs */
--bg-subtle: #F8FAFC;              /* Table headers, input fills, light code blocks */
--bg-hover: rgba(15, 23, 42, 0.04);
--bg-selected: rgba(15, 23, 42, 0.07);
--bg-track: #E2E8F0;               /* Off-state toggle tracks, progress tracks */

/* Borders */
--border-hairline: rgba(15, 23, 42, 0.07);
--border-strong: rgba(15, 23, 42, 0.12);
--border-focus: #0284C7;

/* Typography */
--text-primary: #0F172A;           /* Primary ink (17.7:1 on #FFFFFF) */
--text-secondary: #475569;         /* Secondary ink (7.6:1 on #FFFFFF; MINIMUM floor on #F6F7F9 chrome) */
--text-tertiary: #64748B;          /* White-surface meta/placeholder ONLY (4.76:1 on #FFFFFF; FORBIDDEN on #F6F7F9 chrome!) */

/* Brand & Interactive Accents */
--accent-primary: #0F172A;         /* Primary CTA, active segmented pill, on-state switch */
--accent-primary-hover: #1E293B;
--accent-primary-fg: #FFFFFF;
--accent-focus: #0284C7;           /* 2px focus ring (>= 3:1), links, active main-exit dot */
--accent-soft: rgba(2, 132, 199, 0.08); /* Main-exit row tint, selection count badge */

/* Semantic Status */
--success-text: #15803D;
--success-dot: #10B981;
--success-bg: #F0FDF4;
--success-border: rgba(21, 128, 61, 0.18);

--warning-text: #B45309;
--warning-dot: #F59E0B;
--warning-bg: #FFFBEB;
--warning-border: rgba(180, 83, 9, 0.22);

--danger-text: #DC2626;            /* On #FFFFFF surface (>= 4.8:1) */
--danger-text-on-bg: #B91C1C;      /* Mandatory on --danger-bg #FEF2F2 (5.9:1 AA) for banners & red chips */
--danger-dot: #EF4444;
--danger-bg: #FEF2F2;
--danger-border: rgba(220, 38, 38, 0.20);

/* Latency Scale (always paired with 1-4 bar signal glyph) */
--latency-fast: #15803D;
--latency-ok: #A16207;
--latency-slow: #C2410C;
--latency-bad: #DC2626;
--latency-none: var(--text-tertiary);

/* Elevation */
--shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
--shadow-card: 0 1px 2px rgba(15, 23, 42, 0.03), 0 12px 30px -14px rgba(15, 23, 42, 0.07);
--shadow-card-lg: 0 4px 16px -4px rgba(15, 23, 42, 0.06), 0 22px 44px -18px rgba(15, 23, 42, 0.11);
--shadow-toast: 0 16px 36px -8px rgba(15, 23, 42, 0.28);
```

### 3.2 Dark Theme (`.dark`)

```css
/* Surfaces */
--bg-chrome: #0B1120;              /* L-shaped chrome */
--bg-sidebar: #0B1120;
--bg-canvas: #0D1117;              /* Inset workspace canvas -- MANDATORY 1px top+left hairline! */
--bg-surface: #161B22;             /* Cards, table cards, popovers, dialogs */
--bg-subtle: #1C2128;              /* Table headers, input fills, code blocks */
--bg-hover: rgba(240, 246, 252, 0.05);
--bg-selected: rgba(240, 246, 252, 0.09);
--bg-track: #21262D;

/* Borders */
--border-hairline: rgba(240, 246, 252, 0.08);
--border-strong: rgba(240, 246, 252, 0.14);
--border-focus: #38BDF8;

/* Typography */
--text-primary: #E6EDF3;
--text-secondary: #8B949E;         /* ~5.6:1 on #161B22 */
--text-tertiary: #848D97;          /* ~4.81:1 on #1C2128 --bg-subtle; NEVER use #6E7681 (~4.0:1 FAIL!) */

/* Brand & Interactive Accents */
--accent-primary: #E6EDF3;
--accent-primary-hover: #F0F6FC;
--accent-primary-fg: #0D1117;
--accent-focus: #38BDF8;           /* Sole token-file exception for Logo sky hex */
--accent-soft: rgba(56, 189, 248, 0.12);

/* Semantic Status */
--success-text: #3FB950;
--success-dot: #3FB950;
--success-bg: rgba(63, 185, 80, 0.12);
--success-border: rgba(63, 185, 80, 0.28);

--warning-text: #D29922;
--warning-dot: #D29922;
--warning-bg: rgba(210, 153, 34, 0.10);
--warning-border: rgba(210, 153, 34, 0.28);

--danger-text: #F85149;
--danger-text-on-bg: #FF7B72;      /* High-contrast error text on --danger-bg for banners & red chips */
--danger-dot: #F85149;
--danger-bg: rgba(248, 81, 73, 0.12);
--danger-border: rgba(248, 81, 73, 0.28);

/* Latency Scale */
--latency-fast: #3FB950;
--latency-ok: #D29922;
--latency-slow: #F0883E;
--latency-bad: #F85149;
--latency-none: var(--text-tertiary);

/* Elevation (Dark relies on surface steps + hairlines) */
--shadow-sm: 0 1px 2px rgba(2, 6, 23, 0.35);
--shadow-card: 0 1px 2px rgba(2, 6, 23, 0.40), 0 8px 24px -12px rgba(2, 6, 23, 0.55);
--shadow-card-lg: 0 8px 28px -6px rgba(2, 6, 23, 0.65);
--shadow-toast: 0 16px 36px -8px rgba(2, 6, 23, 0.72);
```

> **CRITICAL DARK-MODE INVARIANT:** Because `#0B1120` (chrome, luminance `0.0057`) and `#0D1117` (canvas, luminance `0.0066`) are nearly equal in brightness, the inset canvas MUST always render a visible `1px solid var(--border-hairline)` on its top and left boundaries (`border-top-left-radius: 14px`). Elevated containers (`#161B22`) provide secondary separation.

---

## 4. Depth, Radii, Typography & Motion

### 4.1 Depth Strategy
- **Hairline-First + Whisper Diffuse Shadow:** Table rows and list rows have `box-shadow: none`. Cards and active sidebar navigation items use `1px solid var(--border-hairline)` + `var(--shadow-card)`. Floating menus, auth popover, and Tray Popover use `var(--shadow-card-lg)`. Toasts use `var(--shadow-toast)`.

### 4.2 Desktop-Converged Radius Ladder
Marketing `rounded-3xl` (`24px`) radii from the brand studio are **BANNED** inside the desktop client.
- `6px`: Chips, tags, `<kbd>`, micro-badges
- `9px - 10px`: Buttons, inputs, segmented controls (inner thumb `7px`), sidebar nav items, search inputs
- `14px`: Cards, table cards, preset app cards, inset workspace canvas top-left corner
- `16px`: Popovers, auth popover, custom Tray Popover (`304x456`), dropdown menus
- `18px`: Modal dialogs (Process Picker, Preset Library, confirmation dialogs)
- `9999px`: Status pills, toggle switches, mode badges

### 4.3 Local-Only Typography (Zero CDN / Zero Google Fonts)
- **Sans Stack:** `"Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Microsoft YaHei UI", system-ui, sans-serif`
- **Mono Stack:** `"Cascadia Mono", "SF Mono", ui-monospace, Menlo, Consolas, monospace` (used exclusively for PIDs, ports, file paths, domains, CIDRs, JSON, logs, byte counts, and engine tags).
- **Type Scale:**
  - `11.5px`: Badges, metadata, captions, mono technical subtitles
  - `12.5px`: Controls, buttons, table headers & rows, nav items
  - `13px`: Body copy, descriptions, form labels
  - `14px` (`font-weight: 600`): Section headings, card titles
  - `16px` (`font-weight: 600`): Dialog & drawer titles
  - `18px` (`font-weight: 600`, `letter-spacing: -0.015em`): Single-row page titles (`40px` page header height)
- **Numeric Discipline:** `font-variant-numeric: tabular-nums` is mandatory on every latency readout, throughput rate, PID, port, rule index, count, and timestamp.

### 4.4 Restrained Motion & Reduced-Motion Guarantee (G9)
- **Inherited Tactile Polish:**
  - Segmented control thumb (`::before` or animated indicator) uses `transition: transform 200ms cubic-bezier(0.34, 1.25, 0.64, 1)`.
  - Row actions reveal smoothly on `:hover` and `:focus-within` (`150ms ease-out`).
  - Active Sidebar nav item elevates to a white surface card (`--bg-surface`, `1px solid var(--border-hairline)`, `--shadow-card`).
- **Explicitly Excluded:** Warm color alphas, pastel icon tiles, icon rotation on hover, decorative rainbow gradients on controls/dividers/progress bars.
- **Reduced Motion (`@media (prefers-reduced-motion: reduce)`):** Disable all spring transitions (`transition-duration: 0.01ms`), breathing status dots, radar sweeps, and skeleton pulse/shimmer animations.

---

## 5. Information Architecture (8 Views + Custom Tray Popover)

### 5.1 Three-Group Navigation Sidebar
Groups are separated by `12px` spacing and a `1px` hairline divider (no uppercase group labels). All icons are monochrome `lucide-react` at `16px`, `strokeWidth={1.5}` (active: `--text-primary`, inactive: `--text-secondary`).

| Group | View | `NavTab` | Icon | Trailing Indicator |
| :--- | :--- | :--- | :--- | :--- |
| Traffic | Nodes | `nodes` | `Server` | Node count |
| Traffic | Chains | `chains` | `Waypoints` | Saved chain count |
| Traffic | Apps | `apps` | `AppWindow` | Active rule count + amber dot ONLY on recovery fault |
| Traffic | Routing | `routing` | `GitBranch` | Rule count |
| Traffic | DNS | `dns` | `Globe` | `FakeIP` badge when enabled |
| Observe | Monitor | `monitor` | `Activity` | Active connection count |
| System | Core | `core` | `Code2` | Core status dot |
| System | Settings | `settings` | `Settings` | `--accent-focus` dot when update available |

- **Responsive Sidebar Widths:**
  - `>= 1200px`: `212px` full sidebar + compact bottom **Main Exit** card (active node/chain/group name, active failover member subtitle, protocol/group badge, clickable latency beacon, `:10808` port copy -- takeover summary, master power, and NetGuard live exclusively in the TitleBar Takeover Popover to avoid chrome duplication)
  - `1000px - 1199px`: `188px` compact sidebar + compact bottom **Main Exit** card
  - `< 1000px`: `64px` icon rail (tooltips on hover/focus; bottom condenses to clickable signal beacon)

### 5.2 Unified Plain-Language Takeover Mental Model (TitleBar, Sidebar & Tray Popover)
Users answer two clean questions without seeing technical implementation jargon:
1. **Mode (`Rule | Global | Direct`):** How captured traffic is routed.
2. **Traffic Takeover (`Takeover Status Pill` -> `344px` Takeover Popover):** Which apps enter Bypax:
   - **Master Power (`Connect` / `Disconnect`):** TitleBar Takeover Popover footer and Tray header expose a single `Power` action (`Connect` / `Disconnect`). Connecting starts the proxy core and restores the user's last active takeover profile (defaulting to System Proxy on first use); disconnecting cleanly stops the core, disarms System Proxy via NetGuard, and releases any privileged capture session.
   - **Lightweight On-Demand Takeover:**
     - **System Proxy** switch: Proxy-aware apps (browsers, terminals). Coexists with App Proxy.
     - **App Proxy** switch (with active rule count + quick link to `Apps`): Transparent per-app capture for IDEs, CLIs, and non-proxy-aware apps.
   - **TUN All-Traffic** switch: Whole-device virtual network interface. Mutually exclusive with `App Proxy`, and automatically disarms redundant `System Proxy` when enabled so browser traffic is never double-proxied.
   - **Local Port Only (`:10808`)** row: Runs the local HTTP/SOCKS5 inbound port with zero OS-level takeover, with 1-click copy address.
   - **Inline Auth Popover (`320px`):** Enabling `App Proxy` or `TUN` while no privileged helper session is connected closes the Takeover Popover and opens the anchored Auth Popover (Windows: single GUI-bound `Authorize for this session (UAC)` with zero background service registration; macOS: `Install background helper` via `launchd`), resuming automatically after approval.

### 5.3 Frameless TitleBar (`44px`) Responsive Ladder

- **Platform Chrome Alignment:** Windows places native window controls (`46x44`, close hover `#C42B1C` white glyph) on the far right and renders the monochrome brand tile + wordmark on the left. macOS uses native `Overlay` traffic lights (`x: 16, y: 22`) on the far left and omits the duplicate top-left brand tile/wordmark, leaving the traffic-light inset clean (`padding-left: 82px`). The TitleBar never displays underlying engine version numbers.
- **Calm Center Discipline & Zero Throughput Jitter:** Across ALL window widths (`940px - 1920px`), the center region contains **ONLY 2 controls**: `[Rule | Global | Direct]` + ONE unified **Takeover Status Pill** (`Proxy off`, `Local :10808`, `System Proxy`, `App Proxy (N)`, `Sys + Apps (N)`, `TUN All-Traffic`, amber dot on recovery fault, spinner while switching). Both Down/Up throughput readouts occupy fixed `84px` right-aligned `tabular-nums` slots, and at `>= 1160px` the TitleBar uses a symmetric 3-column CSS Grid (`grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]`) so live speed fluctuations never shift the centered controls.

| Window Width | TitleBar Composition |
| :--- | :--- |
| `>= 1280px` | Mode segmented + hairline divider + Unified Takeover Status Pill (`w-[344px]` popover) + Down/Up throughput + Locale + Theme (+ Windows brand mark & window controls on Windows) |
| `1100px - 1279px` | Hide Windows wordmark text; keep Mode + Takeover Status Pill + Down/Up throughput visible; Locale + Theme merge into a single Appearance menu button |
| `940px - 1099px` | Keep Mode + Takeover Status Pill + Down/Up throughput visible with zero wrapping or clipping |

### 5.4 Custom Tray Popover (`304 x 456`)
- **Surface Hierarchy (Contrast Guard):** Root container MUST use `--bg-surface` (`#FFFFFF` Light / `#161B22` Dark) and inner cards (Main Exit card, Takeover group) MUST use `--bg-subtle` (`#F8FAFC` Light / `#1C2128` Dark) -- NEVER `--bg-chrome` -- so metadata labels meet WCAG AA contrast.
- `16px` radius, `var(--shadow-card-lg)`, strictly clamped inside the current monitor work area (including 720p @ 150% DPI).
- Vertical sections: (1) Header with monochrome mark, `Bypax`, one-line takeover summary (truncated with `title`), and single `Connect` / `Disconnect` (`Power` icon) toggle; (2) Main Exit card (SVG flag, node name, latency, up/down speed, protocol badge); (3) Mode segmented (`Rule | Global | Direct`); (4) Takeover block (`System Proxy` switch + `App Proxy / TUN` 3-way segmented, auto-disarming System Proxy when TUN is enabled); (5) Active Apps quick-link row (`N apps proxied >`, shown when `App Proxy` is active); (6) Footer actions (Open Window, Copy Proxy Address `:10808`, Restore Network, Quit with hover-only danger styling).
- Cross-window theme and locale synchronization via `bypax-state-sync` + `storage` events.

### 5.5 Core View Specifications
- **`NodesView`:**
  1. Top-right header keeps strictly **2 action controls**: a unified **Test Split Button** (`Test Latency` primary 1-click Real-Delay + optional integrated Exit IP verification over the warm keep-alive tunnel; split chevron menu with `Real-Delay Latency (Visible)`, `Bandwidth Speed (Main Exit)`, `Batch Select & Test...`, and `Direct ISP Benchmark`) and `+ Add Node` (opens unified `DraggableDialog` with `Links / Base64 / JSON / YAML`, `Add by Parameters`, and `Subscription URL`).
  2. Every subscription always renders in the group tab strip (even 0-node or failed-sync subscriptions), with `whitespace-nowrap shrink-0` pill labels, subtle `Link2` icon, fixed-width `.sub-tab-actions` (`inline-size: 42px` always reserved so hover/focus/active transitions animate opacity only (`0.55` -> `1`) with `0px` horizontal shift and zero `flex-wrap` 1-row/2-row oscillation), and right-click context menu.
  3. Search bar uses responsive width (`w-[220px] sm:w-[244px] xl:w-[268px]`) with inline `X` clear button and non-truncating placeholder across `940px - 1440px` in EN & zh-CN.
  4. Locked 7-column resizable table (`Node Name | Proto | Address | Rules | Exit | Latency | Action`) with strict header-cell alignment parity, `ResizeObserver`-driven scrollbar-gutter sync (`paddingRight` on header), clickable sort on `Node Name` & `Latency`, drag-to-resize column dividers persisted to `localStorage` (`bypax-nodes-col-widths-v2`), and `Auto-Fit Columns` via divider double-click, header right-click menu, or compact toolbar button.
  5. Dedicated `Exit` column displays clickable verified country flag + 2-letter ISO code pill (with subtle amber mismatch dot when verified country differs from remark flag), opening a `w-[292px]` Exit IP Details Popover with location, IP + copy + IPv4/IPv6 badge, ISP/ASN, source timestamp, `Re-check`, and `Change API` shortcut.
  6. Nodes requiring Xray outbound features (`XHTTP`, `ECH`, `VLESS Encryption`) display compact `XHTTP`/`ECH` micro-tags and clickable amber `Needs Xray` guidance when the optional plugin is not installed.
  7. Bandwidth Speed Test (`SpeedTestModal`): triggered via the unified `NodesView` header Test Split Button (`Bandwidth Speed (Main Exit)`, `Direct ISP Benchmark`, or `Batch Select & Test...` inline selection strip supporting both `Test Latency (N)` and `Test Bandwidth (N)` with checkboxes inline in Column 1, zero extra columns), Node/Chain right-click context menu (`Test Bandwidth`), Sidebar Main Exit quick button, `ChainsView` toolbar, or `SettingsView` (`Test Direct ISP`). Uses native `<dialog>` with 5-step progress (`Prepare -> Ping -> Download -> Upload -> Summary`), primary `Mbps` + secondary `MB/s` KPI cards, dual-phase SVG throughput waveform, serial batch queue results table, collapsible live logs, Cloudflare Speed default with automatic CacheFly fallback, and optional clickable micro-subline (`↓248M`) inside the Latency cell once measured.
- **`RoutingView`:**
  1. Dedicated **Outbound Policy Groups** card (`OutboundGroupsPanel`) directly below the Route Tester supporting 4 strategies -- **Priority Failover (`fallback`)** with ordered members, live Clash API health-check watchdog, amber failover badge, unhealthy member indicators, 1-click `Probe health now`, and per-group `autoFailback` (2-consecutive-healthy debounce), plus **Auto Speedtest (`urltest`)**, **Auto + Manual Lock (`auto_selector`)**, and **Manual Switch (`selector`)** -- with 1-click machine quick-fill (auto-sorted UDP -> TCP) and full target integration across Routing Rules, Flow Canvas, App Proxy Rules, Main Exit, and Route Tester / Regression cases.
  2. Clicking `Sync Rule-Sets` opens a native `<dialog>` live progress card (`RuleSetSyncModal`, `640px` max width) featuring a right-aligned live elapsed status pill, flush linear progress track, 5-stage horizontal stepper (`Collect -> Channel -> Download -> Verify -> Reload`) with per-step durations, channel/progress/volume metadata chips, per-rule-set live status badges, real-time timestamped monospace event log console (`+0.000s`), instant cancellation, diagnostic log copy, and retry-failed actions.
- **`CoreView`:**
  1. Primary Proxy Core Binary banner uses state-driven actions: when installed and up-to-date, displays ONLY `Check Update` + `...` overflow menu (with `Re-download Core`, `Import Binary`, `Restart Core`, `Start / Stop Core`, `Open Data & Logs Folder`, `Copy Binary Path`); shows primary `Download Core` when missing, or `Update to {tag}` when an update is available / downloading.
  2. Optional **Xray Outbound Plugin** card directly below uses the exact same state-driven rhythm (`Check Update` + `...` when installed & up-to-date, with `Re-download Plugin`, `Import Local Binary...`, `Copy Binary Path`, `Uninstall Plugin`; shows `Download Plugin` when missing, or `Update to {tag}` when an update is available / downloading).
  3. `Compiled JSON` tab includes a segmented `Primary Config | Xray Sidecar` switcher whenever `compiled.xrayConfig` is active.
- **`AppsView`:**
  1. Single-row `48px` **Engine & Status Strip** (`--bg-surface` card): engine status + platform subtitle (`WinDivert . Zero-TUN` on Windows, `utun . Path Routing` on macOS), a direct App Proxy toggle switch synced 1:1 with the TitleBar (or `Switch to App Proxy` CTA while TUN is active; macOS shows `launchd Daemon` Install CTA until installed), and overflow menu (`...`) with stop-helper, 1-click legacy service/driver cleanup, driver diagnostics, live logs shortcut, and native `logs/` folder launcher.
  2. **Quiet Recovery Banner** (rendered ONLY on real faults -- legacy service/driver conflict, HVCI block, missing driver, signature failure, helper timeout; NEVER on healthy standby). Legacy conflicts surface even in standby with 1-click `Clean Up & Repair`; HVCI block MUST provide a one-click `Use all-traffic mode (TUN) instead` fallback. Fault raises amber dots in Sidebar `Apps`, TitleBar Takeover Pill, and Tray icon.
  3. **Quick Presets Strip** (`grid-template-columns: repeat(auto-fill, minmax(196px, 1fr))`, `gap: 8px`): 7 compact one-click template tiles (`Antigravity`, `Cursor`, `VS Code`, `Git & SSH`, `Discord`, `Telegram`, `Steam`), neutral initial monogram fallback (zero emojis), live detection status dot, and a single state badge (`+ Add` -> appends rule below; `Added` / `Paused` -> smoothly scrolls to and highlights the linked rule row). Zero duplicate switches or outbound selectors above the table.
  4. **Unified App Rules Table** (`52px` rows): single source of truth for ALL rules (preset-originated with a quiet `Preset` pill + custom rules), drag + `Alt+Up/Down` keyboard priority reorder, unified 6-option **Target Selector** (`Follow Routing` / `Main Exit` / `Auto Region` / `Specific Node` / `Direct` / `Reject`) with amber fallback chip on deleted nodes, `+N` overflow process counter with full hover list, inline expandable L4 process + L7 3-state domain override editor (icon + text + color triple-encoding), and macOS external child process 1-click `Include` / `Ignore` inline prompt bar.
  5. **Running Process / macOS `.app` Picker Modal (`640px`):** Running Processes + Installed Apps tabs, expandable ancestor process tree (`Antigravity.exe -> language_server -> node.exe`), middle-truncated paths with `title`.
  6. **Dry-Run Tester Drawer (`400px` right slide-over):** 3-step vertical routing timeline (`Process match` -> `Domain override` -> `Final exit`).
- **`MonitorView`:** Real ancestor-attributed Process column (`Antigravity > node.exe`, fallback `App Proxy (origin expired)` -- never exposing `bypax-service.exe`), plain-language `Source` column + filter (`System Proxy` / `App Proxy` / `TUN`), deduplication KPI tooltip + separate `Local direct` / `Local block` sub-counter.
- **`SettingsView`:** Preserves full native self-update card (check, changelog, streaming progress, cancel, restart-to-update) and autostart controls; includes **Exit IP Detection** controls and **Bandwidth Speed Test** controls (provider `auto` Cloudflare -> CacheFly fallback / `cloudflare` / `cachefly` / `custom`, profile `fast | standard | deep`, parallel streams `1 | 2 | 4 | 8`, custom URLs, and `Test Direct ISP`) inside Network & Ports, **AI Agent Integration** card (`bypax-cli` status, tabbed `MCP Config | CLI Examples` with escaped absolute paths and copy confirmation), and **About Bypax** card featuring `>= 48px` `<BrandLogo variant="color" />`.

---

## 6. Zero-Overflow `@container` Layout Rules (G1 & G2)

- **Window Bounds:** Default `1180 x 760`; Tauri `minWidth: 940`, `minHeight: 620`. Content floor = `720px` (verified in **English**, which is 1.6x-2.2x longer than zh-CN).
- **Hard Table Rule:** Fixed `min-width` on any `<table>` or table wrapper is **STRICTLY BANNED**. Every table MUST use `width: 100%; table-layout: fixed`, primary name column `minmax(0, 1fr)` (or `minmax(160px, 1fr)` with fixed columns clamped to container width via `ResizeObserver`) with ellipsis truncation + `title` attribute (G3), and CSS container queries (`container-type: inline-size`) to collapse P4 -> P3 -> P2 columns while keeping all P1 columns visible at `940x620` EN.

### Column Priority Matrices (`@container`)

| Table | P1 (Always Visible) | P2 (`>= 600px` or condensed) | P3 (`>= 760px`) | P4 (`>= 960px`) |
| :--- | :--- | :--- | :--- | :--- |
| **NodesView** | Name (Flag + Remark, `1fr`), Exit (Verified Flag + ISO), Latency (Signal + ms, right) | Protocol (`132px` resizable), Actions (`116px` resizable; hover overlay `< 600px`) | Address `server:port` (`168px` resizable, folds into Name subline `760-959px`) | Rule Ref (`112px` resizable, tooltip `< 960px`) |
| **AppsView Rules** | Order/Drag (`44px`), Name + Match Summary (`1fr`), Target (`140px`), Enabled (`56px`) | Actions (`96px` -> `...` menu when narrow) | Domain Overrides (`140px` -> folds into subline) | -- |
| **MonitorView** | Process (`Antigravity > node.exe`), Target Host, Traffic | Source (`System Proxy / App Proxy / TUN`), Rule chip | Duration / Chain | Start Time / Inbound Tag |
| **Process Picker** | Ancestor Tree + Name, Checkbox | PID (`mono`) | Middle-truncated Path (`title` full) | -- |

---

## 7. Pre-Paint Anti-Flash & Native WebView2 Readiness (R1)

Preventing a white flash on dark systems requires BOTH native window initialization and pre-paint HTML synchronization:
1. **Native Window Background (Owned by `src-tauri/tauri.conf.json` & Tauri Startup):**
   - `src-tauri/tauri.conf.json` MUST set `"backgroundColor": "#F6F7F9"` on the main window definition so WebView2 never paints an unstyled default white backing surface before HTML loads.
   - Tauri window & tray-popup initialization (`src-tauri/src/lib.rs` and `src-tauri/src/tray.rs`) MUST resolve the persisted/system theme before calling `.show()` and apply native `set_background_color` (`#0B1120` when Dark or System-Dark, `#F6F7F9` when Light; Tray Popover `#161B22` Dark / `#FFFFFF` Light).
2. **Synchronous Pre-Paint Inline Script (`index.html`):**
   - `index.html` MUST include a minimal synchronous inline `<script>` before stylesheet/app mount that reads `localStorage.getItem('bypax-theme')` (fallback `matchMedia('(prefers-color-scheme: dark)')`), toggles `document.documentElement.classList.toggle('dark', isDark)`, and sets `document.documentElement.style.backgroundColor` to `#0B1120` (Dark) or `#F6F7F9` (Light) (or `#161B22`/`#FFFFFF` when `?view=tray`) immediately before first paint.

---

## 8. Studio Slate Anti-Drift Prohibition Checklist (Gate A / Gate B)

Every PR and pre-release audit MUST verify zero violations across these 12 rules:

1. **Zero Warm-Theme Leakage:** Reject any occurrence of `rgba(70,52,28`, `rgba(255,240,220`, `#fbfaf8`, `#1f1e1c`, `#cf4529`, or `04-notion-arc-warm` warm alphas in `src/`.
2. **Zero Pure Black:** Reject `#000000` or `#000` in CSS/TSX UI styles (SVG `<mask>` black knockout inside `BrandLogo.tsx` and macOS template PNG assets excepted).
3. **Radius Ceiling:** Reject Tailwind `rounded-3xl` or any `border-radius > 18px` on UI surfaces/controls (excluding `9999px`/`rounded-full` pills and the Logo squircle).
4. **Zero External Network Assets (G8):** Reject `fonts.googleapis.com`, `fonts.gstatic.com`, `cdn.tailwindcss.com`, or any remote font/CSS/script URL in `index.html`, `src/`, or `src-tauri/tauri.conf.json` CSP.
5. **Rainbow Isolation (G10):** Reject BOTH raw Logo rainbow hexes (`#38BDF8`, `#4ADE80`, `#FACC15`, `#FB923C`, `#F43F5E`, `#3B82F6`) AND 105%-saturation baked Logo hexes (`#33BFFD`, `#46E27F`, `#FFCF10`, `#FF9238`, `#F93A5B`, `#3681FB`) anywhere outside `src/components/BrandLogo.tsx`, `scripts/generate-bypax-assets.mjs`, `src-tauri/icons/**`, `assets/**`, and `public/favicon.svg` (sole documented token exception: `#38BDF8` for Dark `--accent-focus` in `src/styles/tokens.css` / `src/index.css`).
6. **Semantic Token Discipline:** Reject hardcoded hex/rgb colors inside `src/features/**` and `src/components/**` (except `BrandLogo.tsx` and native Windows close-button hover `#C42B1C`).
7. **Contrast Floor Guards (G4):**
   - Light chrome (`#F6F7F9`): NEVER use `--text-tertiary` (`#64748B`, 4.44:1 fail) for informative text anywhere on chrome surfaces -- specifically, Sidebar trailing counts/badges and TitleBar labels/throughput MUST use `--text-secondary` (`#475569`) or `--text-primary` (`#0F172A`).
   - Tray Popover: MUST use `--bg-surface` (`#FFFFFF` / `#161B22`) as root surface and `--bg-subtle` (`#F8FAFC` / `#1C2128`) for inner cards (never `--bg-chrome`).
   - Danger Banners & Red Chips: MUST use `--danger-text-on-bg` (`#B91C1C` Light, 5.9:1 on `#FEF2F2`; `#FF7B72` Dark) -- NEVER `--danger-text` (`#DC2626`, 4.40:1 fail) on `--danger-bg`.
   - Dark mode: NEVER use `#6E7681` (~4.0:1 fail); use `--text-tertiary: #7D8590` (~5.0:1).
8. **Mandatory Dark Canvas Hairline:** Verify `.dark` inset workspace canvas visibly renders `1px solid var(--border-hairline)` along top and left edges.
9. **Zero Fixed Table `min-width` (G1/G2):** Reject `min-w-[...]` or CSS `min-width` on all tables and table scroll wrappers; zero horizontal overflow at `1440x900`, `1100x760`, and `940x620` in EN and zh-CN.
10. **Mark Placement Discipline:** In-app `< 48px` chrome (TitleBar and Tray Popover header) uses `<BrandLogo variant="monochrome" />`; OS System Tray uses transparent-background full-rainbow `tray-color*.png` (`icon_as_template = false`); `<BrandLogo variant="color" />` squircle appears ONLY at `>= 48px` (About card, empty states).
11. **Reduced Motion Compliance (G9):** Verify `prefers-reduced-motion: reduce` suppresses all spring curves, pulsing dots, and skeleton animations.
12. **ASCII, Locale Parity & Brand Hygiene (G11/G12):**
    - 100% pure 7-bit ASCII in all `*.ts`, `*.tsx`, `*.js`, `*.mjs`, `*.css`, `*.rs`, `*.yml`, `*.ps1` files.
    - Exact 100% key set parity between `src/locales/en.json` and `src/locales/zh-CN.json`.
    - Zero `sing-box`, `portline`, `bypath`, or `macOS Network Extension` in user-facing UI strings, banners, titles, or localStorage keys.
