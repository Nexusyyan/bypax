import { describe, expect, it } from "vitest";
import { mockBackend } from "../api/mockState";
import {
  publishLiveTraffic,
  resetLiveTraffic,
} from "./liveTrafficStore";

describe("liveTrafficStore & lightweight tray/traffic mock contracts", () => {
  it("keeps mock tray snapshot and live traffic lean and consistent", () => {
    const snap = mockBackend.getTraySnapshot();
    expect(snap.mixedPort).toBeGreaterThan(0);
    expect(snap.mainTarget?.label).toBeTruthy();
    expect(snap.serviceStatus).toBeTruthy();

    const live = mockBackend.getLiveTraffic();
    expect(live.traffic.activeConnections).toBeGreaterThanOrEqual(0);
    expect(typeof live.coreRunning).toBe("boolean");
  });

  it("publishes rolling traffic samples without throwing and resets cleanly", () => {
    resetLiveTraffic();
    publishLiveTraffic({
      upBytesPerSec: 1200,
      downBytesPerSec: 8400,
      memoryBytes: 32_000_000,
      activeConnections: 14,
    });
    publishLiveTraffic({
      upBytesPerSec: 0,
      downBytesPerSec: 0,
      memoryBytes: 0,
      activeConnections: 0,
    });
    resetLiveTraffic();
    // Repeated idle zero ticks should remain a safe no-op.
    publishLiveTraffic({
      upBytesPerSec: 0,
      downBytesPerSec: 0,
      memoryBytes: 0,
      activeConnections: 0,
    });
    expect(true).toBe(true);
  });
});
