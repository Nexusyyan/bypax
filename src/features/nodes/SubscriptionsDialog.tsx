import { useEffect, useState } from "react";
import {
  AlertCircle,
  Check,
  Clock,
  Layers,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { DraggableDialog } from "../../components/DraggableDialog";
import type { Dict } from "../../i18n";
import type { NodeSubGroupMode, SubscriptionGroup, SubscriptionUndoInfo } from "../../types";
import { normalizeSubGroupMode } from "../../utils/nodeGrouping";

interface SubscriptionsDialogProps {
  open: boolean;
  initialSubId?: string | null;
  dict: Dict;
  subscriptions: SubscriptionGroup[];
  subscriptionUndos: SubscriptionUndoInfo[];
  refreshingSubId: string | null;
  undoingSubId: string | null;
  failedSubIds: Set<string>;
  onClose: () => void;
  onRefresh: (id: string) => Promise<void>;
  onUndo: (id: string) => Promise<void>;
  onImport: (
    name: string,
    url: string,
    autoUpdateHours?: number,
    userAgent?: string,
  ) => Promise<void>;
  onUpdate: (sub: SubscriptionGroup, refreshNow?: boolean) => Promise<void>;
  onDelete: (id: string, deleteNodes: boolean) => Promise<void>;
}

const AUTO_UPDATE_OPTIONS = [0, 6, 12, 24, 48, 168];

const GROUP_BY_OPTIONS: NodeSubGroupMode[] = [
  "none",
  "machine",
  "server",
  "region",
  "protocol",
  "custom",
];

function formatAutoUpdateBadge(hours: number, dict: Dict): string {
  if (!hours || hours <= 0) return dict.nodes.subAutoManual;
  if (hours >= 24 && hours % 24 === 0) {
    return dict.nodes.subAutoEveryDays.replace("{days}", String(hours / 24));
  }
  return dict.nodes.subAutoEveryHours.replace("{hours}", String(hours));
}

function groupByLabel(mode: NodeSubGroupMode, dict: Dict): string {
  switch (mode) {
    case "machine":
      return dict.nodes.groupByMachine;
    case "server":
      return dict.nodes.groupByServer;
    case "region":
      return dict.nodes.groupByRegion;
    case "protocol":
      return dict.nodes.groupByProtocol;
    case "custom":
      return dict.nodes.groupByCustom;
    default:
      return dict.nodes.groupByNone;
  }
}

export function SubscriptionsDialog({
  open,
  initialSubId = null,
  dict,
  subscriptions,
  subscriptionUndos,
  refreshingSubId,
  undoingSubId,
  failedSubIds,
  onClose,
  onRefresh,
  onUndo,
  onImport,
  onUpdate,
  onDelete,
}: SubscriptionsDialogProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");
  const [editHours, setEditHours] = useState(24);
  const [editUserAgent, setEditUserAgent] = useState("");
  const [editGroupBy, setEditGroupBy] = useState<NodeSubGroupMode>("none");
  const [editGroupRule, setEditGroupRule] = useState("");
  const [editError, setEditError] = useState<string | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);

  const [addingNew, setAddingNew] = useState(false);
  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [newHours, setNewHours] = useState(24);
  const [newUa, setNewUa] = useState("");
  const [newError, setNewError] = useState<string | null>(null);
  const [savingNew, setSavingNew] = useState(false);

  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deleteWithNodes, setDeleteWithNodes] = useState(false);

  const startEdit = (sub: SubscriptionGroup) => {
    setAddingNew(false);
    setDeletingId(null);
    setEditingId(sub.id);
    setEditName(sub.name);
    setEditUrl(sub.url);
    setEditHours(sub.autoUpdateHours);
    setEditUserAgent(sub.userAgent ?? "");
    setEditGroupBy(normalizeSubGroupMode(sub.groupBy));
    setEditGroupRule(sub.groupRule ?? "");
    setEditError(null);
  };

  // Focus directly into the clicked subscription's Edit Card when opened from a tab
  useEffect(() => {
    if (!open) return;
    if (initialSubId) {
      const target = subscriptions.find((s) => s.id === initialSubId);
      if (target) {
        startEdit(target);
        return;
      }
    }
    setEditingId(null);
    setDeletingId(null);
    setAddingNew(false);
  }, [open, initialSubId]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleSaveEdit = async (sub: SubscriptionGroup, refreshNow: boolean) => {
    const cleanName = editName.trim();
    const cleanUrl = editUrl.trim();
    if (!cleanName) {
      setEditError(dict.nodes.subErrName);
      return;
    }
    if (!/^https?:\/\//i.test(cleanUrl)) {
      setEditError(dict.nodes.subErrUrl);
      return;
    }
    setEditError(null);
    setSavingEdit(true);
    try {
      await onUpdate(
        {
          ...sub,
          name: cleanName,
          url: cleanUrl,
          autoUpdateHours: editHours,
          userAgent: editUserAgent.trim() || null,
          groupBy: editGroupBy === "none" ? null : editGroupBy,
          groupRule: editGroupBy === "custom" ? editGroupRule.trim() || null : null,
        },
        refreshNow,
      );
      setEditingId(null);
    } catch (err) {
      setEditError(String(err));
    } finally {
      setSavingEdit(false);
    }
  };

  const handleAddNew = async () => {
    const cleanUrl = newUrl.trim();
    if (!/^https?:\/\//i.test(cleanUrl)) {
      setNewError(dict.nodes.subErrUrl);
      return;
    }
    setNewError(null);
    setSavingNew(true);
    try {
      await onImport(
        newName.trim() || dict.nodes.subNamePlaceholder,
        cleanUrl,
        newHours,
        newUa.trim() || undefined,
      );
      setNewName("");
      setNewUrl("");
      setNewHours(24);
      setNewUa("");
      setAddingNew(false);
    } catch (err) {
      setNewError(String(err));
    } finally {
      setSavingNew(false);
    }
  };

  return (
    <DraggableDialog
      open={open}
      nonModal
      onClose={onClose}
      title={dict.nodes.subsTitle}
      subtitle={dict.nodes.dragWindowHint}
      closeLabel={dict.nodes.cancel}
      dragHandleLabel={dict.nodes.dragWindowHint}
      resetPositionLabel={dict.nodes.resetWindowPos}
      storageKey="bypax-subs-dialog-pos-v1"
      widthClass="w-[min(640px,calc(100vw-24px))]"
      heightClass="max-h-[min(86dvh,760px)]"
      bodyClassName="flex min-h-0 flex-1 flex-col overflow-hidden"
      headerActions={
        <button
          type="button"
          onClick={() => {
            setEditingId(null);
            setDeletingId(null);
            setNewError(null);
            setAddingNew((v) => !v);
          }}
          className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
        >
          <Plus className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
          {dict.nodes.subAddNewBtn}
        </button>
      }
    >
      {/* Compact Subscription Switcher when editing or browsing multiple subscriptions */}
      {subscriptions.length > 1 && !addingNew && (
        <div className="flex flex-wrap items-center gap-1.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2 text-[11.5px]">
          <span className="shrink-0 font-medium text-[var(--text-secondary)]">
            {dict.nodes.subSwitcherLabel}:
          </span>
          {subscriptions.map((s) => {
            const active = editingId === s.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => startEdit(s)}
                className={`inline-flex items-center gap-1 rounded-[7px] px-2 py-0.5 font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                    : "border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <span className="max-w-[140px] truncate">{s.name}</span>
                <span className="font-mono text-[10.5px] opacity-75 num-tabular">
                  {s.nodeCount}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Inline Add New Subscription Panel */}
      {addingNew && (
        <div className="space-y-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3.5 text-[12px]">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div className="space-y-1 sm:col-span-2">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.nodes.subNameLabel}
              </label>
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder={dict.nodes.subNamePlaceholder}
                className="ui-input h-8 w-full px-2.5 text-[12px]"
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.nodes.subAutoUpdateLabel}
              </label>
              <select
                value={newHours}
                onChange={(e) => setNewHours(Number(e.target.value))}
                className="ui-select h-8 w-full px-2 text-[12px]"
              >
                {AUTO_UPDATE_OPTIONS.map((h) => (
                  <option key={h} value={h}>
                    {formatAutoUpdateBadge(h, dict)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.subUrlLabel}
            </label>
            <input
              type="url"
              value={newUrl}
              onChange={(e) => setNewUrl(e.target.value)}
              placeholder={dict.nodes.subUrlPlaceholder}
              className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
            />
          </div>

          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-secondary)]">
              {dict.nodes.subUaLabel}
            </label>
            <input
              type="text"
              value={newUa}
              onChange={(e) => setNewUa(e.target.value)}
              placeholder={dict.nodes.subUaPh}
              className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
            />
          </div>

          {newError && (
            <div
              className="flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[11.5px]"
              style={{
                borderColor: "var(--danger-border)",
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-text-on-bg)",
              }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
              <span>{newError}</span>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-0.5">
            <button
              type="button"
              onClick={() => setAddingNew(false)}
              className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
            >
              {dict.nodes.cancel}
            </button>
            <button
              type="button"
              disabled={savingNew}
              onClick={() => void handleAddNew()}
              className="ui-btn-primary h-7 px-3 text-[11.5px]"
            >
              {dict.nodes.confirmSync}
            </button>
          </div>
        </div>
      )}

      {/* Subscriptions List */}
      <div className="min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain [scrollbar-gutter:stable]">
        {subscriptions.length === 0 ? (
          <div className="p-8 text-center text-[12.5px] text-[var(--text-secondary)]">
            {dict.nodes.subsEmpty}
          </div>
        ) : (
          subscriptions.map((sub) => {
            const busy = refreshingSubId === sub.id;
            const undoing = undoingSubId === sub.id;
            const undoInfo = subscriptionUndos.find((u) => u.subscriptionId === sub.id) ?? null;
            const failed = failedSubIds.has(sub.id);
            const isEditing = editingId === sub.id;
            const isDeleting = deletingId === sub.id;
            const subMode = normalizeSubGroupMode(sub.groupBy);

            return (
              <div key={sub.id} className="px-4 py-3 text-[12px]">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate font-semibold text-[var(--text-primary)]">
                        {sub.name}
                      </span>
                      <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] num-tabular text-[var(--text-secondary)]">
                        {sub.nodeCount} {dict.nodes.subsNodes}
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-1 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-secondary)]">
                        <Clock className="h-2.5 w-2.5" strokeWidth={1.6} />
                        {formatAutoUpdateBadge(sub.autoUpdateHours, dict)}
                      </span>
                      {subMode !== "none" && (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-focus)]">
                          <Layers className="h-2.5 w-2.5" strokeWidth={1.6} />
                          {groupByLabel(subMode, dict)}
                        </span>
                      )}
                      {failed && (
                        <button
                          type="button"
                          onClick={() => void onRefresh(sub.id)}
                          className="shrink-0 rounded-[6px] border px-1.5 py-0.5 text-[11px] font-medium cursor-pointer"
                          style={{
                            borderColor: "var(--danger-border)",
                            backgroundColor: "var(--danger-bg)",
                            color: "var(--danger-text-on-bg)",
                          }}
                        >
                          {dict.nodes.subsFailed} {"\u00b7"} {dict.nodes.subsRetry}
                        </button>
                      )}
                    </div>
                    <div
                      className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                      title={sub.url}
                    >
                      {sub.url}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    {undoInfo && (
                      <button
                        type="button"
                        disabled={undoing || busy}
                        onClick={() => void onUndo(sub.id)}
                        title={dict.nodes.subUndoHint.replace(
                          "{count}",
                          String(undoInfo.previousNodeCount),
                        )}
                        className="ui-btn-secondary h-7 px-2 text-[11.5px]"
                      >
                        <RotateCcw
                          className={`h-3 w-3 text-[var(--text-secondary)] ${
                            undoing ? "animate-spin" : ""
                          }`}
                          strokeWidth={1.6}
                        />
                        <span className="hidden sm:inline">{dict.nodes.subUndoBtn}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => (isEditing ? setEditingId(null) : startEdit(sub))}
                      aria-label={dict.nodes.subEditBtn}
                      title={dict.nodes.subEditBtn}
                      className={`h-7 px-2 text-[11.5px] ${
                        isEditing ? "ui-btn-primary" : "ui-btn-secondary"
                      }`}
                    >
                      <Pencil className="h-3 w-3" strokeWidth={1.6} />
                      <span className="hidden sm:inline">{dict.nodes.subEditBtn}</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy || undoing}
                      onClick={() => void onRefresh(sub.id)}
                      className="ui-btn-secondary h-7 px-2 text-[11.5px]"
                    >
                      <RefreshCw
                        className={`h-3 w-3 ${busy ? "animate-spin" : ""}`}
                        strokeWidth={1.6}
                      />
                      <span className="hidden sm:inline">{dict.nodes.subsRefresh}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(null);
                        setDeleteWithNodes(false);
                        setDeletingId((prev) => (prev === sub.id ? null : sub.id));
                      }}
                      aria-label={dict.nodes.actDelete}
                      className="ui-btn-danger-ghost h-7 w-7 p-0"
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                  </div>
                </div>

                {/* Inline Edit Form */}
                {isEditing && (
                  <div className="mt-3 space-y-2.5 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-subtle)] p-3">
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <div className="space-y-1 sm:col-span-2">
                        <label className="block text-[11px] font-medium text-[var(--text-primary)]">
                          {dict.nodes.subNameLabel}
                        </label>
                        <input
                          type="text"
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          className="ui-input h-8 w-full px-2.5 text-[12px]"
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-primary)]">
                          {dict.nodes.subAutoUpdateLabel}
                        </label>
                        <select
                          value={editHours}
                          onChange={(e) => setEditHours(Number(e.target.value))}
                          className="ui-select h-8 w-full px-2 text-[12px]"
                        >
                          {AUTO_UPDATE_OPTIONS.map((h) => (
                            <option key={h} value={h}>
                              {formatAutoUpdateBadge(h, dict)}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-[var(--text-primary)]">
                        {dict.nodes.subUrlLabel}
                      </label>
                      <input
                        type="url"
                        value={editUrl}
                        onChange={(e) => setEditUrl(e.target.value)}
                        className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                      />
                    </div>

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-primary)]">
                          {dict.nodes.subDefaultGroupBy}
                        </label>
                        <select
                          value={editGroupBy}
                          onChange={(e) => setEditGroupBy(e.target.value as NodeSubGroupMode)}
                          className="ui-select h-8 w-full px-2 text-[12px]"
                        >
                          {GROUP_BY_OPTIONS.map((m) => (
                            <option key={m} value={m}>
                              {groupByLabel(m, dict)}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                          {dict.nodes.subUaLabel}
                        </label>
                        <input
                          type="text"
                          value={editUserAgent}
                          onChange={(e) => setEditUserAgent(e.target.value)}
                          placeholder={dict.nodes.subUaPh}
                          className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                        />
                      </div>
                    </div>

                    {editGroupBy === "custom" && (
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                          {dict.nodes.groupRuleHint}
                        </label>
                        <input
                          type="text"
                          value={editGroupRule}
                          onChange={(e) => setEditGroupRule(e.target.value)}
                          placeholder={dict.nodes.groupRulePh}
                          className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                        />
                      </div>
                    )}

                    {editError && (
                      <div
                        className="flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[11.5px]"
                        style={{
                          borderColor: "var(--danger-border)",
                          backgroundColor: "var(--danger-bg)",
                          color: "var(--danger-text-on-bg)",
                        }}
                      >
                        <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
                        <span>{editError}</span>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-end gap-2 pt-0.5">
                      <button
                        type="button"
                        onClick={() => setEditingId(null)}
                        className="ui-btn-ghost h-7 px-2.5 text-[11.5px]"
                      >
                        {dict.nodes.cancel}
                      </button>
                      <button
                        type="button"
                        disabled={savingEdit}
                        onClick={() => void handleSaveEdit(sub, false)}
                        className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
                      >
                        <Check className="h-3 w-3" strokeWidth={1.7} />
                        {dict.nodes.subSaveBtn}
                      </button>
                      <button
                        type="button"
                        disabled={savingEdit}
                        onClick={() => void handleSaveEdit(sub, true)}
                        className="ui-btn-primary h-7 px-3 text-[11.5px]"
                      >
                        <RefreshCw
                          className={`h-3 w-3 ${savingEdit ? "animate-spin" : ""}`}
                          strokeWidth={1.6}
                        />
                        {dict.nodes.subSaveAndRefreshBtn}
                      </button>
                    </div>
                  </div>
                )}

                {/* Inline Delete Confirmation */}
                {isDeleting && (
                  <div
                    className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-[9px] border px-3 py-2 text-[11.5px]"
                    style={{
                      borderColor: "var(--danger-border)",
                      backgroundColor: "var(--danger-bg)",
                      color: "var(--danger-text-on-bg)",
                    }}
                  >
                    <div className="space-y-1">
                      <div className="font-medium">{dict.nodes.subDeleteConfirm}</div>
                      <label className="flex items-center gap-1.5 text-[11px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={deleteWithNodes}
                          onChange={(e) => setDeleteWithNodes(e.target.checked)}
                          className="h-3.5 w-3.5 accent-[var(--danger-dot)]"
                        />
                        <span>{dict.nodes.subDeleteWithNodes}</span>
                      </label>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setDeletingId(null)}
                        className="ui-btn-secondary h-7 px-2.5 text-[11px]"
                      >
                        {dict.nodes.cancel}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          void onDelete(sub.id, deleteWithNodes);
                          setDeletingId(null);
                        }}
                        className="rounded-[7px] border px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                        style={{
                          borderColor: "var(--danger-border)",
                          backgroundColor: "var(--bg-surface)",
                          color: "var(--danger-text)",
                        }}
                      >
                        {dict.nodes.actDelete}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </DraggableDialog>
  );
}
