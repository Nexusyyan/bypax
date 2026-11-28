import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { GripHorizontal, RotateCcw, X } from "lucide-react";

interface DraggableDialogProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  closeLabel: string;
  dragHandleLabel: string;
  resetPositionLabel: string;
  /** When true, renders as a floating non-blocking panel so the user can inspect the view behind it. */
  nonModal?: boolean;
  widthClass?: string;
  storageKey?: string;
  headerActions?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}

const VIEWPORT_MARGIN = 10;

interface Pos {
  x: number;
  y: number;
}

function clampToViewport(x: number, y: number, width: number, height: number): Pos {
  const maxX = Math.max(VIEWPORT_MARGIN, window.innerWidth - width - VIEWPORT_MARGIN);
  const maxY = Math.max(VIEWPORT_MARGIN, window.innerHeight - height - VIEWPORT_MARGIN);
  return {
    x: Math.round(Math.min(Math.max(VIEWPORT_MARGIN, x), maxX)),
    y: Math.round(Math.min(Math.max(VIEWPORT_MARGIN, y), maxY)),
  };
}

function readPersistedPos(storageKey?: string): Pos | null {
  if (!storageKey || typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<Pos>;
    if (typeof parsed.x === "number" && typeof parsed.y === "number") {
      return { x: parsed.x, y: parsed.y };
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function writePersistedPos(storageKey: string | undefined, pos: Pos | null) {
  if (!storageKey || typeof window === "undefined") return;
  try {
    if (!pos) {
      window.localStorage.removeItem(storageKey);
    } else {
      window.localStorage.setItem(storageKey, JSON.stringify(pos));
    }
  } catch {
    // ignore
  }
}

export function DraggableDialog({
  open,
  title,
  subtitle,
  onClose,
  closeLabel,
  dragHandleLabel,
  resetPositionLabel,
  nonModal = false,
  widthClass = "w-[min(560px,calc(100vw-24px))]",
  storageKey,
  headerActions,
  footer,
  children,
}: DraggableDialogProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState<Pos | null>(null);
  const [hasMoved, setHasMoved] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const dragStateRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
  } | null>(null);

  const centerPanel = useCallback(() => {
    const el = panelRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const cx = Math.round((window.innerWidth - rect.width) / 2);
    const cy = Math.round(Math.max(24, (window.innerHeight - rect.height) / 2));
    const clamped = clampToViewport(cx, cy, rect.width, rect.height);
    setPos(clamped);
    setHasMoved(false);
    writePersistedPos(storageKey, null);
  }, [storageKey]);

  useLayoutEffect(() => {
    if (!open) {
      setPos(null);
      setHasMoved(false);
      setDragging(false);
      return;
    }
    const el = panelRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const persisted = readPersistedPos(storageKey);
    if (persisted) {
      setPos(clampToViewport(persisted.x, persisted.y, rect.width, rect.height));
      setHasMoved(true);
    } else {
      const cx = Math.round((window.innerWidth - rect.width) / 2);
      const cy = Math.round(Math.max(24, (window.innerHeight - rect.height) / 2));
      setPos(clampToViewport(cx, cy, rect.width, rect.height));
      setHasMoved(false);
    }
  }, [open, storageKey]);

  useEffect(() => {
    if (!open) return;
    const onResize = () => {
      const el = panelRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      setPos((prev) => {
        if (!prev) return prev;
        return clampToViewport(prev.x, prev.y, rect.width, rect.height);
      });
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("resize", onResize);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  const startPointerDrag = (e: React.PointerEvent<HTMLElement>, fromHandleButton: boolean) => {
    if (e.button !== 0) return;
    if (!fromHandleButton) {
      const target = e.target as HTMLElement | null;
      if (target?.closest("button, input, select, textarea, a, [data-no-drag='true']")) {
        return;
      }
    }
    const el = panelRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragStateRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      originX: rect.left,
      originY: rect.top,
    };
    setDragging(true);
  };

  const movePointerDrag = (e: React.PointerEvent<HTMLElement>) => {
    const state = dragStateRef.current;
    if (!state || state.pointerId !== e.pointerId) return;
    const el = panelRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const next = clampToViewport(
      state.originX + (e.clientX - state.startX),
      state.originY + (e.clientY - state.startY),
      rect.width,
      rect.height,
    );
    setPos(next);
    setHasMoved(true);
  };

  const endPointerDrag = (e: React.PointerEvent<HTMLElement>) => {
    const state = dragStateRef.current;
    if (!state || state.pointerId !== e.pointerId) return;
    dragStateRef.current = null;
    setDragging(false);
    const el = panelRef.current;
    if (el) {
      const rect = el.getBoundingClientRect();
      const finalPos = clampToViewport(rect.left, rect.top, rect.width, rect.height);
      setPos(finalPos);
      writePersistedPos(storageKey, finalPos);
      setAnnouncement(`${title} (${finalPos.x}, ${finalPos.y})`);
    }
  };

  const handleGripKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    const el = panelRef.current;
    if (!el) return;
    const step = e.shiftKey ? 40 : 16;
    let dx = 0;
    let dy = 0;
    if (e.key === "ArrowLeft") dx = -step;
    else if (e.key === "ArrowRight") dx = step;
    else if (e.key === "ArrowUp") dy = -step;
    else if (e.key === "ArrowDown") dy = step;
    else if (e.key === "Home") {
      e.preventDefault();
      centerPanel();
      setAnnouncement(resetPositionLabel);
      return;
    } else {
      return;
    }
    e.preventDefault();
    const rect = el.getBoundingClientRect();
    const cur = pos ?? { x: rect.left, y: rect.top };
    const next = clampToViewport(cur.x + dx, cur.y + dy, rect.width, rect.height);
    setPos(next);
    setHasMoved(true);
    writePersistedPos(storageKey, next);
    setAnnouncement(`${title} (${next.x}, ${next.y})`);
  };

  if (!open) return null;

  const panelStyle: React.CSSProperties = pos
    ? { left: `${pos.x}px`, top: `${pos.y}px`, margin: 0 }
    : { left: "50%", top: "50%", transform: "translate(-50%, -50%)", margin: 0 };

  const panelNode = (
    <div
      ref={panelRef}
      role="dialog"
      aria-modal={!nonModal}
      aria-labelledby={titleId}
      style={panelStyle}
      className={`ui-modal fixed z-50 flex max-h-[calc(100vh-24px)] flex-col overflow-hidden ${widthClass}`}
    >
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>

      {/* Draggable Header Bar */}
      <div
        onPointerDown={(e) => startPointerDrag(e, false)}
        onPointerMove={movePointerDrag}
        onPointerUp={endPointerDrag}
        onPointerCancel={endPointerDrag}
        onDoubleClick={centerPanel}
        data-dragging={dragging ? "true" : "false"}
        className="ui-drag-handle flex shrink-0 items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3"
      >
        <div className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            aria-label={dragHandleLabel}
            title={dragHandleLabel}
            onPointerDown={(e) => {
              e.stopPropagation();
              startPointerDrag(e, true);
            }}
            onPointerMove={movePointerDrag}
            onPointerUp={endPointerDrag}
            onPointerCancel={endPointerDrag}
            onKeyDown={handleGripKeyDown}
            data-dragging={dragging ? "true" : "false"}
            className="ui-drag-handle flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
          >
            <GripHorizontal className="h-3.5 w-3.5" strokeWidth={1.6} />
          </button>
          <div className="min-w-0">
            <h3
              id={titleId}
              className="truncate text-[15px] font-semibold tracking-[-0.01em] text-[var(--text-primary)]"
            >
              {title}
            </h3>
            {subtitle && (
              <p className="truncate text-[11.5px] text-[var(--text-secondary)]">{subtitle}</p>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1" data-no-drag="true">
          {headerActions}
          {hasMoved && (
            <button
              type="button"
              onClick={centerPanel}
              aria-label={resetPositionLabel}
              title={resetPositionLabel}
              className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)]"
            >
              <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label={closeLabel}
            title={closeLabel}
            className="ui-btn-ghost h-7 w-7 p-0"
          >
            <X className="h-4 w-4" strokeWidth={1.6} />
          </button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>

      {footer && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3">
          {footer}
        </div>
      )}
    </div>
  );

  if (nonModal) {
    return panelNode;
  }

  return (
    <div
      className="fixed inset-0 z-50"
      style={{ backgroundColor: "var(--backdrop-scrim)" }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {panelNode}
    </div>
  );
}
