import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

let dbInstance: DatabaseSync | null = null;
let currentDbPath: string | null = null;

/**
 * Resolves SQLITE_DB_PATH (defaulting to ./data/feedback.sqlite) and ensures
 * its parent directory exists for disk-backed databases.
 */
export function resolveSqliteDbPath(customPath?: string): string {
  const configured = customPath || process.env.SQLITE_DB_PATH || './data/feedback.sqlite';
  if (configured === ':memory:') return ':memory:';
  const resolved = path.resolve(process.cwd(), configured);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true });
  return resolved;
}

/**
 * Runs idempotent schema initialization / migrations for feedback, users,
 * server-side sessions, login attempt tracking, and password resets.
 */
export function runDbMigrations(db: DatabaseSync): void {
  db.exec(`
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS feedback (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      content_hash TEXT NOT NULL,
      predicted_level TEXT NOT NULL,
      predicted_score INTEGER NOT NULL,
      user_label TEXT NOT NULL CHECK(user_label IN ('scam', 'safe', 'unsure')),
      scam_type TEXT,
      comment_redacted TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_feedback_hash ON feedback(content_hash);

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT,
      auth_provider TEXT NOT NULL DEFAULT 'local' CHECK(auth_provider IN ('local', 'google')),
      preferred_language TEXT NOT NULL DEFAULT 'en' CHECK(preferred_language IN ('en', 'hi', 'ta')),
      terms_accepted_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      remember_me INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS login_attempts (
      attempt_key TEXT PRIMARY KEY,
      failed_count INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON password_resets(token_hash);
  `);
}

/**
 * Returns the shared SQLite DatabaseSync connection and applies migrations if needed.
 */
export function getAppDb(customPath?: string): DatabaseSync {
  const target = resolveSqliteDbPath(customPath);
  if (dbInstance && currentDbPath === target) {
    return dbInstance;
  }
  if (dbInstance) {
    dbInstance.close();
  }
  dbInstance = new DatabaseSync(target);
  currentDbPath = target;
  runDbMigrations(dbInstance);
  return dbInstance;
}

export function closeAppDb(): void {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
    currentDbPath = null;
  }
}
