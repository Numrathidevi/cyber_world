import fs from 'node:fs';
import path from 'node:path';

export interface RulesConfig {
  version: string;
  textSignals: Record<string, { weight: number; patterns: string[] }>;
  legitimateSafetyDisclaimers: string[];
  riskyEmailExtensions: string[];
}

export interface BlocklistConfig {
  version: string;
  blockedDomains: string[];
  shortenerDomains: string[];
  suspiciousTlds: string[];
  trustedDomains: string[];
  protectedBrandKeywords: string[];
}

export interface ThresholdsConfig {
  version: string;
  weights: {
    textRules: number;
    urlAnalysis: number;
    emailAuth: number;
    mlModel: number;
  };
  riskLevels: {
    lowMax: number;
    mediumMax: number;
    highMax: number;
  };
  blocklistOverrideMinScore: number;
  conflictSpreadThreshold: number;
  limits: {
    maxTextLength: number;
    maxUrlLength: number;
    maxEmailLength: number;
    maxImageBase64Bytes: number;
    maxRedirects: number;
    maxSandboxDownloadBytes: number;
    externalApiTimeoutMs: number;
    llmTimeoutMs: number;
  };
  cache: {
    maxEntries: number;
    ttlMs: number;
  };
  rateLimit: {
    windowMs: number;
    maxRequestsPerWindow: number;
  };
}

let cachedRules: RulesConfig | null = null;
let cachedBlocklist: BlocklistConfig | null = null;
let cachedThresholds: ThresholdsConfig | null = null;

function readConfigFile<T>(filename: string): T {
  const configDir = path.resolve(process.cwd(), 'config');
  const targetPath = path.resolve(configDir, filename);
  if (!targetPath.startsWith(configDir + path.sep)) {
    throw new Error('Invalid config path');
  }
  const raw = fs.readFileSync(targetPath, 'utf-8');
  return JSON.parse(raw) as T;
}

export function getRulesConfig(): RulesConfig {
  if (!cachedRules) {
    cachedRules = readConfigFile<RulesConfig>('rules.json');
  }
  return cachedRules;
}

export function getBlocklistConfig(): BlocklistConfig {
  if (!cachedBlocklist) {
    cachedBlocklist = readConfigFile<BlocklistConfig>('blocklist.json');
  }
  return cachedBlocklist;
}

export function getThresholdsConfig(): ThresholdsConfig {
  if (!cachedThresholds) {
    cachedThresholds = readConfigFile<ThresholdsConfig>('thresholds.json');
  }
  return cachedThresholds;
}

export function clearConfigCache(): void {
  cachedRules = null;
  cachedBlocklist = null;
  cachedThresholds = null;
}
