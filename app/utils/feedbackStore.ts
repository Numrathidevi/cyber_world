import type { DatabaseSync } from 'node:sqlite';
import { getAppDb } from '../db/sqlite.ts';
import type { FeedbackInput } from '../types.ts';
import { redactPII } from './piiRedactor.ts';

export interface FeedbackSummary {
  totalFeedback: number;
  byUserLabel: Record<string, number>;
}

export function getFeedbackDb(customPath?: string): DatabaseSync {
  return getAppDb(customPath);
}

/**
 * Stores opt-in anonymous feedback only (content SHA-256 hash + verdict + redacted optional note).
 * Never persists raw user messages, emails, or URLs.
 */
export function saveFeedback(input: FeedbackInput, customPath?: string): { id: number } {
  const db = getFeedbackDb(customPath);
  const safeComment = input.comment
    ? redactPII(input.comment).redactedText.slice(0, 300)
    : null;

  const stmt = db.prepare(`
    INSERT INTO feedback (
      content_hash,
      predicted_level,
      predicted_score,
      user_label,
      scam_type,
      comment_redacted,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  const result = stmt.run(
    input.contentHash.slice(0, 64),
    input.predictedLevel,
    Math.round(input.predictedScore),
    input.userLabel,
    input.scamType ?? null,
    safeComment,
    new Date().toISOString(),
  );

  return { id: Number(result.lastInsertRowid) };
}

export function getFeedbackSummary(customPath?: string): FeedbackSummary {
  const db = getFeedbackDb(customPath);
  const rows = db.prepare(`
    SELECT user_label, COUNT(*) as cnt
    FROM feedback
    GROUP BY user_label
  `).all() as Array<{ user_label: string; cnt: number }>;

  const byUserLabel: Record<string, number> = { scam: 0, safe: 0, unsure: 0 };
  let totalFeedback = 0;
  for (const row of rows) {
    byUserLabel[row.user_label] = Number(row.cnt);
    totalFeedback += Number(row.cnt);
  }
  return { totalFeedback, byUserLabel };
}
