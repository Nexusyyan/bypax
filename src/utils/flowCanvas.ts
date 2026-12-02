import type { EdgeChange, NodeChange } from "@xyflow/react";

export interface RoutingPinState {
  pinnedTargets: string[];
  hiddenDefaults: string[];
}

/**
 * Computes next pinned/hidden state when unpinning an exit target on RoutingFlowCanvas.
 * Default auto-region exits (top-3 regions) are recorded in `hiddenDefaults` so they stay
 * hidden until re-pinned or referenced by a rule.
 */
export function unpinRoutingExitState(
  state: RoutingPinState,
  targetValue: string,
  defaultAutoTargets: ReadonlySet<string>,
): RoutingPinState {
  const nextPinned = state.pinnedTargets.filter((t) => t !== targetValue);
  const nextHidden =
    defaultAutoTargets.has(targetValue) && !state.hiddenDefaults.includes(targetValue)
      ? [...state.hiddenDefaults, targetValue]
      : state.hiddenDefaults;
  return {
    pinnedTargets: nextPinned,
    hiddenDefaults: nextHidden,
  };
}

/**
 * Computes next pinned/hidden state when pinning an exit target onto RoutingFlowCanvas.
 * Restores hidden default auto-region exits without duplicating them in `pinnedTargets`.
 */
export function pinRoutingExitState(
  state: RoutingPinState,
  targetValue: string,
  defaultAutoTargets: ReadonlySet<string>,
): RoutingPinState {
  const nextHidden = state.hiddenDefaults.filter((t) => t !== targetValue);
  const nextPinned =
    defaultAutoTargets.has(targetValue) || state.pinnedTargets.includes(targetValue)
      ? state.pinnedTargets
      : [...state.pinnedTargets, targetValue];
  return {
    pinnedTargets: nextPinned,
    hiddenDefaults: nextHidden,
  };
}

/**
 * Strips raw `remove` changes from ReactFlow's `onNodesChange` callback so deletions are
 * routed exclusively through explicit domain state handlers (`onBeforeDelete`).
 */
export function stripNodeRemoveChanges<T extends NodeChange>(changes: T[]): T[] {
  return changes.filter((change) => change.type !== "remove");
}

/**
 * Strips raw `remove` changes from ReactFlow's `onEdgesChange` callback so edge removals
 * stay synchronized with domain state.
 */
export function stripEdgeRemoveChanges<T extends EdgeChange>(changes: T[]): T[] {
  return changes.filter((change) => change.type !== "remove");
}

/**
 * Extracts valid removable hop IDs from a batch of ReactFlow nodes selected for deletion,
 * ignoring fixed endpoints (source/sink).
 */
export function extractRemovableChainHopIds(
  nodes: ReadonlyArray<{ id: string }>,
  hopPrefix: string,
  protectedIds: ReadonlySet<string>,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const node of nodes) {
    if (protectedIds.has(node.id)) continue;
    if (!node.id.startsWith(hopPrefix)) continue;
    const hopId = node.id.slice(hopPrefix.length);
    if (hopId && !seen.has(hopId)) {
      seen.add(hopId);
      out.push(hopId);
    }
  }
  return out;
}
