import { useCallback, useEffect, useRef, useState } from "react";

export interface UsePointerReorderOptions {
  count: number;
  disabled?: boolean;
  onReorder: (fromIndex: number, toIndex: number) => void;
  onAnnouncement?: (message: string) => void;
  getItemLabel?: (index: number) => string;
}

export interface PointerReorderState {
  dragIndex: number | null;
  dropSlot: number | null;
  markerTop: number | null;
  dragTranslateY: number;
}

/**
 * Convert an insertion slot (0..length) into the final destination index after removing `fromIndex`.
 * Returns `null` when dropping back into the item's own slot (no-op).
 */
export function resolveReorderTarget(
  length: number,
  fromIndex: number,
  dropSlot: number,
): number | null {
  if (length <= 1 || fromIndex < 0 || fromIndex >= length) return null;
  const clamped = Math.max(0, Math.min(length, dropSlot));
  if (clamped === fromIndex || clamped === fromIndex + 1) return null;
  return clamped > fromIndex ? clamped - 1 : clamped;
}

/**
 * Pure list reorder helper moving item at `fromIndex` to `toIndex`.
 */
export function reorderList<T>(items: readonly T[], fromIndex: number, toIndex: number): T[] {
  if (
    fromIndex < 0 ||
    fromIndex >= items.length ||
    toIndex < 0 ||
    toIndex >= items.length ||
    fromIndex === toIndex
  ) {
    return items.slice();
  }
  const next = items.slice();
  const [moved] = next.splice(fromIndex, 1);
  next.splice(toIndex, 0, moved);
  return next;
}

function findScrollContainer(el: HTMLElement | null): HTMLElement | null {
  let cur: HTMLElement | null = el;
  while (cur) {
    const style = window.getComputedStyle(cur);
    const overflowY = style.overflowY;
    if (
      (overflowY === "auto" || overflowY === "scroll" || overflowY === "overlay") &&
      cur.scrollHeight > cur.clientHeight + 1
    ) {
      return cur;
    }
    cur = cur.parentElement;
  }
  return null;
}

function getOrderedItemElements(listEl: HTMLElement): HTMLElement[] {
  return Array.from(
    listEl.querySelectorAll<HTMLElement>(":scope > [data-reorder-item='true']"),
  );
}

/**
 * Pointer-based single-axis vertical drag-and-drop reordering hook.
 * Follows modern-web-guidance `drag-and-drop`:
 * - Dedicated handle with pointer capture and single-pointer tracking.
 * - Layout midpoint calculation (`offsetTop + offsetHeight / 2`) so siblings never jitter.
 * - Explicit insertion drop marker hidden on no-op slots.
 * - Frame-time-scaled edge auto-scrolling inside scrollable lists or ancestor scrollers.
 * - Escape key cancellation and root grabbing cursor toggle.
 */
export function usePointerReorder({
  count,
  disabled = false,
  onReorder,
  onAnnouncement,
  getItemLabel,
}: UsePointerReorderOptions) {
  const listRef = useRef<HTMLDivElement | null>(null);
  const [state, setState] = useState<PointerReorderState>({
    dragIndex: null,
    dropSlot: null,
    markerTop: null,
    dragTranslateY: 0,
  });

  const activeRef = useRef<{
    pointerId: number;
    handleEl: HTMLElement;
    fromIndex: number;
    startContentY: number;
    lastClientY: number;
    dropSlot: number | null;
    rafId: number | null;
    lastFrameTs: number;
    itemOffsetTop: number;
    itemHeight: number;
  } | null>(null);

  const onReorderRef = useRef(onReorder);
  onReorderRef.current = onReorder;
  const onAnnouncementRef = useRef(onAnnouncement);
  onAnnouncementRef.current = onAnnouncement;
  const getItemLabelRef = useRef(getItemLabel);
  getItemLabelRef.current = getItemLabel;
  const countRef = useRef(count);
  countRef.current = count;

  const stopDrag = useCallback((commit: boolean, cancelled = false) => {
    const active = activeRef.current;
    if (!active) return;
    activeRef.current = null;

    if (active.rafId !== null) {
      window.cancelAnimationFrame(active.rafId);
    }
    document.documentElement.classList.remove("ui-reordering");
    try {
      if (active.handleEl.hasPointerCapture(active.pointerId)) {
        active.handleEl.releasePointerCapture(active.pointerId);
      }
    } catch {
      // Ignore release failures on synthetic events or detached elements.
    }

    setState({
      dragIndex: null,
      dropSlot: null,
      markerTop: null,
      dragTranslateY: 0,
    });

    if (cancelled) {
      const label = getItemLabelRef.current?.(active.fromIndex);
      if (label) {
        onAnnouncementRef.current?.(`${label} reorder cancelled`);
      }
      return;
    }

    if (commit && active.dropSlot !== null) {
      const targetIndex = resolveReorderTarget(
        countRef.current,
        active.fromIndex,
        active.dropSlot,
      );
      if (targetIndex !== null) {
        onReorderRef.current(active.fromIndex, targetIndex);
        const label = getItemLabelRef.current?.(active.fromIndex);
        if (label) {
          onAnnouncementRef.current?.(`${label} -> #${targetIndex + 1}`);
        }
      }
    }
  }, []);

  const recomputeAtClientY = useCallback((clientY: number) => {
    const active = activeRef.current;
    const listEl = listRef.current;
    if (!active || !listEl) return;

    const listRect = listEl.getBoundingClientRect();
    const pointerContentY = clientY - listRect.top - listEl.clientTop + listEl.scrollTop;
    const items = getOrderedItemElements(listEl);
    if (items.length === 0) return;

    let slot = items.length;
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      const midpoint = item.offsetTop + item.offsetHeight / 2;
      if (pointerContentY < midpoint) {
        slot = i;
        break;
      }
    }

    const validTarget = resolveReorderTarget(items.length, active.fromIndex, slot);
    let markerTop: number | null = null;
    if (validTarget !== null) {
      if (slot <= 0) {
        markerTop = items[0].offsetTop;
      } else if (slot >= items.length) {
        const last = items[items.length - 1];
        markerTop = last.offsetTop + last.offsetHeight;
      } else {
        const prev = items[slot - 1];
        const next = items[slot];
        markerTop = Math.round((prev.offsetTop + prev.offsetHeight + next.offsetTop) / 2);
      }
    }

    const rawDelta = pointerContentY - active.startContentY;
    const minDelta = -active.itemOffsetTop;
    const maxDelta = Math.max(0, listEl.scrollHeight - active.itemOffsetTop - active.itemHeight);
    const dragTranslateY = Math.round(Math.min(maxDelta, Math.max(minDelta, rawDelta)));

    active.dropSlot = slot;
    setState({
      dragIndex: active.fromIndex,
      dropSlot: validTarget !== null ? slot : null,
      markerTop,
      dragTranslateY,
    });
  }, []);

  const runAutoScrollTick = useCallback(
    (ts: number) => {
      const active = activeRef.current;
      const listEl = listRef.current;
      if (!active || !listEl) return;

      const dtSec = Math.min(0.05, Math.max(0.004, (ts - active.lastFrameTs) / 1000));
      active.lastFrameTs = ts;

      const scrollEl = findScrollContainer(listEl);
      if (scrollEl) {
        const rect = scrollEl.getBoundingClientRect();
        const edgeZone = Math.min(Math.max(active.itemHeight, 36), rect.height / 3);
        const topDist = active.lastClientY - rect.top;
        const bottomDist = rect.bottom - active.lastClientY;

        let velocity = 0;
        if (topDist < edgeZone) {
          const factor = Math.min(2.2, (edgeZone - topDist) / Math.max(1, edgeZone));
          velocity = -Math.max(140, factor * 520);
        } else if (bottomDist < edgeZone) {
          const factor = Math.min(2.2, (edgeZone - bottomDist) / Math.max(1, edgeZone));
          velocity = Math.max(140, factor * 520);
        }

        if (velocity !== 0) {
          const prevScrollTop = scrollEl.scrollTop;
          const nextScrollTop = Math.max(
            0,
            Math.min(scrollEl.scrollHeight - scrollEl.clientHeight, prevScrollTop + velocity * dtSec),
          );
          if (Math.abs(nextScrollTop - prevScrollTop) >= 0.5) {
            scrollEl.scrollTop = nextScrollTop;
            recomputeAtClientY(active.lastClientY);
          }
        }
      }

      if (activeRef.current === active) {
        active.rafId = window.requestAnimationFrame(runAutoScrollTick);
      }
    },
    [recomputeAtClientY],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && activeRef.current) {
        e.preventDefault();
        e.stopPropagation();
        stopDrag(false, true);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      if (activeRef.current) {
        stopDrag(false, false);
      }
    };
  }, [stopDrag]);

  const getHandleProps = useCallback(
    (index: number) => ({
      onPointerDown: (e: React.PointerEvent<HTMLElement>) => {
        if (disabled || countRef.current <= 1) return;
        if (e.button !== 0 || activeRef.current) return;
        const listEl = listRef.current;
        if (!listEl) return;

        const items = getOrderedItemElements(listEl);
        const itemEl = items[index];
        if (!itemEl) return;

        e.preventDefault();
        e.stopPropagation();

        const handleEl = e.currentTarget;
        try {
          handleEl.setPointerCapture(e.pointerId);
        } catch {
          // Ignore synthetic pointer capture error in unit tests.
        }

        const listRect = listEl.getBoundingClientRect();
        const startContentY = e.clientY - listRect.top - listEl.clientTop + listEl.scrollTop;

        activeRef.current = {
          pointerId: e.pointerId,
          handleEl,
          fromIndex: index,
          startContentY,
          lastClientY: e.clientY,
          dropSlot: index,
          rafId: null,
          lastFrameTs: performance.now(),
          itemOffsetTop: itemEl.offsetTop,
          itemHeight: itemEl.offsetHeight,
        };

        document.documentElement.classList.add("ui-reordering");
        setState({
          dragIndex: index,
          dropSlot: null,
          markerTop: null,
          dragTranslateY: 0,
        });
        activeRef.current.rafId = window.requestAnimationFrame(runAutoScrollTick);
      },
      onPointerMove: (e: React.PointerEvent<HTMLElement>) => {
        const active = activeRef.current;
        if (!active || active.pointerId !== e.pointerId) return;
        active.lastClientY = e.clientY;
        recomputeAtClientY(e.clientY);
      },
      onPointerUp: (e: React.PointerEvent<HTMLElement>) => {
        const active = activeRef.current;
        if (!active || active.pointerId !== e.pointerId) return;
        active.lastClientY = e.clientY;
        recomputeAtClientY(e.clientY);
        stopDrag(true, false);
      },
      onPointerCancel: (e: React.PointerEvent<HTMLElement>) => {
        const active = activeRef.current;
        if (!active || active.pointerId !== e.pointerId) return;
        stopDrag(false, true);
      },
      onLostPointerCapture: (e: React.PointerEvent<HTMLElement>) => {
        const active = activeRef.current;
        if (!active || active.pointerId !== e.pointerId) return;
        stopDrag(false, true);
      },
    }),
    [disabled, recomputeAtClientY, runAutoScrollTick, stopDrag],
  );

  const getItemProps = useCallback(
    (index: number) => {
      const isDragged = state.dragIndex === index;
      return {
        "data-reorder-item": "true" as const,
        "data-dragging": isDragged ? ("true" as const) : ("false" as const),
        style: isDragged
          ? ({
              transform: `translate3d(0, ${state.dragTranslateY}px, 0)`,
              position: "relative" as const,
              zIndex: 25,
              pointerEvents: "none" as const,
            } satisfies React.CSSProperties)
          : undefined,
      };
    },
    [state.dragIndex, state.dragTranslateY],
  );

  return {
    listRef,
    dragIndex: state.dragIndex,
    dropSlot: state.dropSlot,
    markerTop: state.markerTop,
    isDragging: state.dragIndex !== null,
    getHandleProps,
    getItemProps,
  };
}
