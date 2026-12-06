import type { ReactNode } from 'react';
import type { HighlightSpan } from '../types.ts';

interface HighlightedTextProps {
  text: string;
  highlights: HighlightSpan[];
}

export function HighlightedText({ text, highlights }: HighlightedTextProps) {
  if (!text) return null;
  if (!highlights || highlights.length === 0) {
    return (
      <p
        className="whitespace-pre-wrap break-words text-sm leading-relaxed"
        style={{ color: 'var(--text-primary)' }}
      >
        {text}
      </p>
    );
  }

  const ordered = [...highlights].sort((a, b) => a.start - b.start);
  const nodes: ReactNode[] = [];
  let cursor = 0;

  ordered.forEach((span, idx) => {
    const start = Math.max(cursor, span.start);
    const end = Math.min(text.length, span.end);
    if (start > cursor) {
      nodes.push(<span key={`plain-${idx}`}>{text.slice(cursor, start)}</span>);
    }
    if (end > start) {
      nodes.push(
        <mark
          key={`mark-${idx}`}
          className="rounded px-1 py-0.5 font-semibold border-b-2"
          style={{
            backgroundColor: 'var(--highlight-bg)',
            color: 'var(--highlight-text)',
            borderColor: 'var(--highlight-border)',
          }}
          title={`${span.category}: ${span.reason}`}
        >
          {text.slice(start, end)}
        </mark>,
      );
      cursor = end;
    }
  });

  if (cursor < text.length) {
    nodes.push(<span key="tail">{text.slice(cursor)}</span>);
  }

  return (
    <div className="space-y-3">
      <p
        className="whitespace-pre-wrap break-words text-sm leading-relaxed"
        style={{ color: 'var(--text-primary)' }}
      >
        {nodes}
      </p>
      <ul
        className="space-y-1.5 border-t pt-3 text-xs"
        style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
      >
        {ordered.slice(0, 6).map((span, idx) => (
          <li key={`legend-${idx}`} className="flex flex-wrap items-baseline gap-1.5">
            <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
              “{span.text}”
            </span>
            <span aria-hidden="true">·</span>
            <span>{span.reason}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
