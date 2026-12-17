import { describe, expect, it } from "vitest";
import { reorderList, resolveReorderTarget } from "./usePointerReorder";

describe("usePointerReorder pure helpers", () => {
  it("treats dropping back into own slot as no-op", () => {
    expect(resolveReorderTarget(5, 2, 2)).toBeNull();
    expect(resolveReorderTarget(5, 2, 3)).toBeNull();
    expect(resolveReorderTarget(5, 0, 0)).toBeNull();
    expect(resolveReorderTarget(5, 0, 1)).toBeNull();
    expect(resolveReorderTarget(5, 4, 4)).toBeNull();
    expect(resolveReorderTarget(5, 4, 5)).toBeNull();
  });

  it("maps upward and downward insertion slots to final destination indices", () => {
    // Move last item (#12, index 11) before first item (slot 0) -> index 0
    expect(resolveReorderTarget(12, 11, 0)).toBe(0);
    // Move second-to-last item (index 10) before index 1 (slot 1) -> index 1
    expect(resolveReorderTarget(12, 10, 1)).toBe(1);
    // Move first item (index 0) after last item (slot 5) -> index 4
    expect(resolveReorderTarget(5, 0, 5)).toBe(4);
    // Move index 1 after index 3 (slot 4) -> index 3
    expect(resolveReorderTarget(5, 1, 4)).toBe(3);
  });

  it("clamps out-of-range slots and handles single/empty lists", () => {
    expect(resolveReorderTarget(0, 0, 0)).toBeNull();
    expect(resolveReorderTarget(1, 0, 1)).toBeNull();
    expect(resolveReorderTarget(4, 3, -2)).toBe(0);
    expect(resolveReorderTarget(4, 0, 99)).toBe(3);
  });

  it("reorders list immutably when moving tail items to top", () => {
    const items = ["n1", "n2", "n3", "n4", "n5"];
    const step1 = reorderList(items, 4, 0);
    expect(step1).toEqual(["n5", "n1", "n2", "n3", "n4"]);
    expect(items).toEqual(["n1", "n2", "n3", "n4", "n5"]);

    const step2 = reorderList(step1, 4, 1);
    expect(step2).toEqual(["n5", "n4", "n1", "n2", "n3"]);
  });
});
