import 'dotenv/config';
import { closeAppDb, getAppDb, resolveSqliteDbPath } from '../app/db/sqlite.ts';

const dbPath = resolveSqliteDbPath();
getAppDb();
closeAppDb();
console.log(`Initialized AI Scam Shield SQLite schema at: ${dbPath}`);
