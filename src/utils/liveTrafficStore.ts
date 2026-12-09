import { useSyncExternalStore } from "react";
import type { TrafficSample } from "../types";

export interface LiveTrafficSnapshot {
  traffic: TrafficSample;
  downHistory: number[];
  upHistory: number[];
}

const HISTORY_LEN = 40;

const INITIAL_TRAFFIC: TrafficSample = {
  upBytesPerSec: 0,
  downBytesPerSec: 0,
  memoryBytes: 0,
  activeConnections: 0,
};

let currentSnapshot: LiveTrafficSnapshot = {
  traffic: INITIAL_TRAFFIC,
  downHistory: Array(HISTORY_LEN).fill(0),
  upHistory: Array(HISTORY_LEN).fill(0),
};

const listeners = new Set<() => void>();

function emitChange() {
  listeners.forEach((listener) => listener());
}

export function publishLiveTraffic(next: TrafficSample): void {
  const prev = currentSnapshot.traffic;
  const downNext = next.downBytesPerSec;
  const upNext = next.upBytesPerSec;
  const sameValues =
    prev.upBytesPerSec === upNext &&
    prev.downBytesPerSec === downNext &&
    prev.memoryBytes === next.memoryBytes &&
    prev.activeConnections === next.activeConnections;

  const lastDown = currentSnapshot.downHistory[currentSnapshot.downHistory.length - 1] ?? 0;
  const lastUp = currentSnapshot.upHistory[currentSnapshot.upHistory.length - 1] ?? 0;
  const allZeroStable =
    sameValues &&
    downNext === 0 &&
    upNext === 0 &&
    lastDown === 0 &&
    lastUp === 0 &&
    currentSnapshot.downHistory.every((v) => v === 0) &&
    currentSnapshot.upHistory.every((v) => v === 0);

  if (allZeroStable) {
    return;
  }

  currentSnapshot = {
    traffic: sameValues ? prev : next,
    downHistory: [...currentSnapshot.downHistory.slice(1), downNext],
    upHistory: [...currentSnapshot.upHistory.slice(1), upNext],
  };
  emitChange();
}

export function resetLiveTraffic(): void {
  currentSnapshot = {
    traffic: INITIAL_TRAFFIC,
    downHistory: Array(HISTORY_LEN).fill(0),
    upHistory: Array(HISTORY_LEN).fill(0),
  };
  emitChange();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): LiveTrafficSnapshot {
  return currentSnapshot;
}

export function useLiveTrafficSnapshot(): LiveTrafficSnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function useLiveTraffic(): TrafficSample {
  return useSyncExternalStore(
    subscribe,
    () => currentSnapshot.traffic,
    () => currentSnapshot.traffic,
  );
}

export function useActiveConnectionCount(): number {
  return useSyncExternalStore(
    subscribe,
    () => currentSnapshot.traffic.activeConnections,
    () => currentSnapshot.traffic.activeConnections,
  );
}
