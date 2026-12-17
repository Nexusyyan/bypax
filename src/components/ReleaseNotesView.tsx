import { useMemo } from "react";
import { parseReleaseNotes, type InlineSpan } from "../utils/releaseNotes";

interface ReleaseNotesViewProps {
  raw: string | null | undefined;
  emptyFallback: string;
  sectionLabels?: Record<string, string>;
}

function renderInlineSpans(spans: InlineSpan[]) {
  return spans.map((span, idx) => {
    if (span.kind === "strong") {
      return (
        <strong key={idx} className="font-semibold text-[var(--text-primary)]">
          {span.text}
        </strong>
      );
    }
    if (span.kind === "code") {
      return (
        <code
          key={idx}
          className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.5 font-mono text-[10.5px] num-tabular text-[var(--text-primary)]"
        >
          {span.text}
        </code>
      );
    }
    return <span key={idx}>{span.text}</span>;
  });
}

export function ReleaseNotesView({
  raw,
  emptyFallback,
  sectionLabels,
}: ReleaseNotesViewProps) {
  const parsed = useMemo(() => parseReleaseNotes(raw), [raw]);

  if (parsed.blocks.length === 0) {
    return (
      <div className="bg-[var(--bg-subtle)] px-4 py-3 text-[12px] text-[var(--text-tertiary)]">
        {emptyFallback}
      </div>
    );
  }

  return (
    <div className="ui-release-notes max-h-64 overflow-y-auto overscroll-contain bg-[var(--bg-subtle)] px-4 py-3 text-[12px] leading-[1.55] text-[var(--text-secondary)]">
      <div className="space-y-3">
        {parsed.blocks.map((block, idx) => {
          if (block.kind === "heading") {
            const label = sectionLabels?.[block.text.toLowerCase()] ?? block.text;
            return (
              <div
                key={idx}
                className="text-[11px] font-semibold tracking-wide text-[var(--text-primary)] uppercase first:pt-0 pt-0.5"
              >
                {label}
              </div>
            );
          }

          if (block.kind === "list") {
            return (
              <ul key={idx} className="space-y-1.5 pl-4 list-disc marker:text-[var(--text-tertiary)]">
                {block.items.map((itemSpans, itemIdx) => (
                  <li key={itemIdx} className="break-words">
                    {renderInlineSpans(itemSpans)}
                  </li>
                ))}
              </ul>
            );
          }

          return (
            <p key={idx} className="break-words">
              {renderInlineSpans(block.spans)}
            </p>
          );
        })}
      </div>
    </div>
  );
}
