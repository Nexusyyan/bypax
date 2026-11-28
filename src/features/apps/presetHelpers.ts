import type { AppPresetStatus, AppProxyRule } from "../../types";

export const PRESET_ORDER = [
  "antigravity",
  "cursor",
  "vscode",
  "git",
  "discord",
  "telegram",
  "steam",
] as const;

export function sortPresets<T extends { id: string }>(presets: readonly T[]): T[] {
  return [...presets].sort((a, b) => {
    const ia = PRESET_ORDER.indexOf(a.id as (typeof PRESET_ORDER)[number]);
    const ib = PRESET_ORDER.indexOf(b.id as (typeof PRESET_ORDER)[number]);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });
}

export function findLinkedPresetRule(
  preset: Pick<AppPresetStatus, "id" | "ruleId">,
  rules: readonly AppProxyRule[],
): AppProxyRule | undefined {
  if (preset.ruleId) {
    const byId = rules.find((r) => r.id === preset.ruleId);
    if (byId) return byId;
  }
  return rules.find((r) => r.presetId === preset.id);
}

export interface RuleChipSummary {
  chips: string[];
  extraProcessCount: number;
}

export function summarizeRuleChips(
  rule: Pick<AppProxyRule, "processNames" | "pathContains" | "macBundlePaths">,
  isMac: boolean,
  maxProcesses = 2,
): RuleChipSummary {
  const limit = Math.max(1, maxProcesses);
  const visibleProcs = rule.processNames.slice(0, limit);
  const extraProcessCount = Math.max(0, rule.processNames.length - visibleProcs.length);
  const pathChips = isMac
    ? rule.macBundlePaths.slice(0, 1)
    : rule.pathContains.slice(0, 1).map((p) => `path: ${p}`);

  return {
    chips: [...visibleProcs, ...pathChips],
    extraProcessCount,
  };
}
