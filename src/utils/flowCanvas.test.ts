import { describe, expect, it } from "vitest";
import {
  extractRemovableChainHopIds,
  pinRoutingExitState,
  stripEdgeRemoveChanges,
  stripNodeRemoveChanges,
  unpinRoutingExitState,
} from "./flowCanvas";

describe("flowCanvas helpers", () => {
  it("unpins default auto-region exit into hiddenDefaults and restores on re-pin", () => {
    const defaults = new Set(["auto:HK", "auto:US", "auto:JP"]);
    const s0 = { pinnedTargets: ["auto:ALL", "n-1"], hiddenDefaults: [] };

    const s1 = unpinRoutingExitState(s0, "auto:HK", defaults);
    expect(s1.pinnedTargets).toEqual(["auto:ALL", "n-1"]);
    expect(s1.hiddenDefaults).toEqual(["auto:HK"]);

    // Idempotent second unpin
    const s1b = unpinRoutingExitState(s1, "auto:HK", defaults);
    expect(s1b.hiddenDefaults).toEqual(["auto:HK"]);

    // Re-pinning restores hidden default without adding duplicate pinnedTargets
    const s2 = pinRoutingExitState(s1, "auto:HK", defaults);
    expect(s2.hiddenDefaults).toEqual([]);
    expect(s2.pinnedTargets).toEqual(["auto:ALL", "n-1"]);
  });

  it("unpins user-pinned non-default auto exit and re-pins cleanly", () => {
    const defaults = new Set(["auto:HK"]);
    const s0 = { pinnedTargets: ["auto:ALL"], hiddenDefaults: [] };

    const s1 = unpinRoutingExitState(s0, "auto:ALL", defaults);
    expect(s1.pinnedTargets).toEqual([]);
    expect(s1.hiddenDefaults).toEqual([]);

    const s2 = pinRoutingExitState(s1, "auto:ALL", defaults);
    expect(s2.pinnedTargets).toEqual(["auto:ALL"]);
    expect(s2.hiddenDefaults).toEqual([]);
  });

  it("strips raw ReactFlow remove changes while preserving select/position/dimensions", () => {
    const nodeChanges = stripNodeRemoveChanges([
      { id: "exit:auto:HK", type: "remove" },
      { id: "exit:auto:US", type: "select", selected: true },
    ]);
    expect(nodeChanges).toEqual([{ id: "exit:auto:US", type: "select", selected: true }]);

    const edgeChanges = stripEdgeRemoveChanges([
      { id: "e1", type: "remove" },
      { id: "e2", type: "select", selected: false },
    ]);
    expect(edgeChanges).toEqual([{ id: "e2", type: "select", selected: false }]);
  });

  it("extracts removable chain hops while protecting source/sink endpoints", () => {
    const protectedIds = new Set(["chain-source", "chain-sink"]);
    const hops = extractRemovableChainHopIds(
      [
        { id: "chain-source" },
        { id: "hop:n-hk-1" },
        { id: "chain-sink" },
        { id: "hop:n-us-2" },
        { id: "hop:n-hk-1" },
      ],
      "hop:",
      protectedIds,
    );
    expect(hops).toEqual(["n-hk-1", "n-us-2"]);
  });
});
