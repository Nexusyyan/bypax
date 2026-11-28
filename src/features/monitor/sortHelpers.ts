export type ConnectionSortMode =
  | "traffic_desc"
  | "traffic_asc"
  | "time_desc"
  | "time_asc";

export type ConnectionSortKey = "traffic" | "time";

export function activeSortKey(mode: ConnectionSortMode): ConnectionSortKey {
  return mode === "traffic_desc" || mode === "traffic_asc" ? "traffic" : "time";
}

export function activeSortDirection(mode: ConnectionSortMode): "desc" | "asc" {
  return mode === "traffic_asc" || mode === "time_asc" ? "asc" : "desc";
}

export function toggleConnectionSort(
  current: ConnectionSortMode,
  key: ConnectionSortKey,
): ConnectionSortMode {
  if (key === "traffic") {
    return current === "traffic_desc" ? "traffic_asc" : "traffic_desc";
  }
  return current === "time_desc" ? "time_asc" : "time_desc";
}

export interface SortableConnectionLike {
  id: string;
  totalBytes: number;
  timestamp: string;
}

export function compareConnectionsBySort(
  a: SortableConnectionLike,
  b: SortableConnectionLike,
  mode: ConnectionSortMode,
): number {
  switch (mode) {
    case "traffic_desc":
      return (
        b.totalBytes - a.totalBytes ||
        b.timestamp.localeCompare(a.timestamp) ||
        a.id.localeCompare(b.id)
      );
    case "traffic_asc":
      return (
        a.totalBytes - b.totalBytes ||
        b.timestamp.localeCompare(a.timestamp) ||
        a.id.localeCompare(b.id)
      );
    case "time_asc":
      return (
        a.timestamp.localeCompare(b.timestamp) ||
        b.totalBytes - a.totalBytes ||
        a.id.localeCompare(b.id)
      );
    case "time_desc":
    default:
      return (
        b.timestamp.localeCompare(a.timestamp) ||
        b.totalBytes - a.totalBytes ||
        a.id.localeCompare(b.id)
      );
  }
}
