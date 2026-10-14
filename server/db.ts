import fs from 'fs';
import path from 'path';
import os from 'os';
import {
  encryptData,
  decryptData,
  maskToken,
  EncryptedPayload,
} from './crypto.js';

export interface AuditEntry {
  timestamp: number;
  action: 'INITIAL_AUTH' | 'TOKEN_REFRESH' | 'API_ACCESS' | 'REVOKED' | 'MANUAL_IMPORT';
  details: string;
}

export interface StoredTokenRecord {
  id: string;
  userId: string | number;
  nickname: string;
  email?: string;
  telefono?: string;
  active?: boolean;
  supabaseUserId?: string;
  supabaseUserEmail?: string;
  siteId: string;
  country: string;
  tokenType: string;
  expiresIn: number; // e.g. 21600 seconds (6 hours)
  expiresAt: number; // ms timestamp
  scope: string;
  encryptedAccessToken: EncryptedPayload;
  encryptedRefreshToken: EncryptedPayload;
  createdAt: number;
  updatedAt: number;
  lastRefreshedAt?: number;
  status: 'active' | 'expired' | 'revoked';
  refreshCount: number;
  auditLogs: AuditEntry[];
  rawMetadata?: Record<string, unknown>;
}

export interface AppSettings {
  clientId: string;
  encryptedClientSecret?: EncryptedPayload;
  defaultCountry: string; // 'ar', 'br', 'mx', 'cl', 'co', 'uy'
  customRedirectUri?: string;
  supabaseUrl?: string;
  encryptedSupabaseKey?: EncryptedPayload;
}

export interface OAuthStateRecord {
  state: string;
  createdAt: number;
  country: string;
  redirectUri: string;
  supabaseUserEmail?: string;
  supabaseUserId?: string;
}

interface DatabaseSchema {
  version: number;
  lastUpdated: number;
  settings: AppSettings;
  tokens: StoredTokenRecord[];
  states: OAuthStateRecord[];
}

function getSafeDataDir(): string {
  const tmpDataDir = path.join(os.tmpdir(), '.mercadotools_data');
  try {
    if (!fs.existsSync(tmpDataDir)) {
      fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
    }
    return tmpDataDir;
  } catch {
    return os.tmpdir();
  }
}

// Initialize in-memory cache
let cachedDb: DatabaseSchema | null = null;

function getDefaultDb(): DatabaseSchema {
  const envClientId = process.env.MELI_CLIENT_ID || '';
  const envClientSecret = process.env.MELI_CLIENT_SECRET || '';
  const envCountry = process.env.MELI_COUNTRY || 'ar';

  const defaultDb: DatabaseSchema = {
    version: 1,
    lastUpdated: Date.now(),
    settings: {
      clientId: envClientId,
      encryptedClientSecret: envClientSecret ? encryptData(envClientSecret) : undefined,
      defaultCountry: envCountry,
    },
    tokens: [],
    states: [],
  };

  return defaultDb;
}

/**
 * Load database from disk or create default
 */
export function getDb(): DatabaseSchema {
  if (cachedDb) return cachedDb;

  const dataDir = getSafeDataDir();
  const dbFile = path.join(dataDir, 'meli_secure_store.json');
  const backupFile = path.join(dataDir, 'meli_secure_store.backup.json');

  try {
    if (fs.existsSync(dbFile)) {
      const data = fs.readFileSync(dbFile, 'utf8');
      cachedDb = JSON.parse(data) as DatabaseSchema;
      return cachedDb;
    }
  } catch (err) {
    console.warn('Error reading database file, trying backup:', err);
    try {
      if (fs.existsSync(backupFile)) {
        const backupData = fs.readFileSync(backupFile, 'utf8');
        cachedDb = JSON.parse(backupData) as DatabaseSchema;
        return cachedDb;
      }
    } catch {
      // Fall through to default
    }
  }

  cachedDb = getDefaultDb();
  saveDb(cachedDb);
  return cachedDb;
}

/**
 * Save database atomically to disk (safe in serverless and read-only environments)
 */
export function saveDb(db: DatabaseSchema): void {
  db.lastUpdated = Date.now();
  cachedDb = db;

  const dataDir = getSafeDataDir();
  const dbFile = path.join(dataDir, 'meli_secure_store.json');
  const backupFile = path.join(dataDir, 'meli_secure_store.backup.json');

  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    }

    const jsonStr = JSON.stringify(db, null, 2);
    const tmpFile = `${dbFile}.${Date.now()}.tmp`;

    fs.writeFileSync(tmpFile, jsonStr, { mode: 0o600 });
    if (fs.existsSync(dbFile)) {
      try {
        fs.copyFileSync(dbFile, backupFile);
      } catch {
        // Ignore backup copy failure
      }
    }
    fs.renameSync(tmpFile, dbFile);
  } catch (err) {
    // In serverless read-only environments, keep changes in cachedDb without crashing
    console.warn('Database write to disk skipped or failed (cached in-memory):', err);
  }
}

/**
 * Clean up expired OAuth states (TTL: 15 minutes)
 */
function cleanupExpiredStates(db: DatabaseSchema) {
  const fifteenMinutesAgo = Date.now() - 15 * 60 * 1000;
  db.states = db.states.filter((s) => s.createdAt > fifteenMinutesAgo);
}

/**
 * Register a new OAuth CSRF state
 */
export function registerOAuthState(
  state: string,
  country: string,
  redirectUri: string,
  supabaseUserEmail?: string,
  supabaseUserId?: string
): void {
  const db = getDb();
  cleanupExpiredStates(db);
  db.states.push({
    state,
    createdAt: Date.now(),
    country,
    redirectUri,
    supabaseUserEmail,
    supabaseUserId,
  });
  saveDb(db);
}

/**
 * Validate and consume an OAuth state token
 */
export function consumeOAuthState(state: string): OAuthStateRecord | null {
  const db = getDb();
  cleanupExpiredStates(db);
  const idx = db.states.findIndex((s) => s.state === state);
  if (idx === -1) {
    // If running in development or simulator mode, state might be flexible, but let's check
    return null;
  }
  const [record] = db.states.splice(idx, 1);
  saveDb(db);
  return record;
}

/**
 * Store or update a Mercado Libre token record
 */
export function upsertTokenRecord(params: {
  userId: string | number;
  nickname?: string;
  email?: string;
  supabaseUserId?: string;
  supabaseUserEmail?: string;
  siteId: string;
  country: string;
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  scope: string;
  rawMetadata?: Record<string, unknown>;
  action?: AuditEntry['action'];
  actionDetails?: string;
}): StoredTokenRecord {
  const db = getDb();
  const now = Date.now();
  const expiresAt = now + params.expiresIn * 1000;

  const encryptedAccessToken = encryptData(params.accessToken != null ? String(params.accessToken) : '');
  const encryptedRefreshToken = encryptData(params.refreshToken != null ? String(params.refreshToken) : '');

  const existingIdx = db.tokens.findIndex(
    (t) => String(t.userId) === String(params.userId)
  );

  const action = params.action || (existingIdx >= 0 ? 'TOKEN_REFRESH' : 'INITIAL_AUTH');
  const details =
    params.actionDetails ||
    (existingIdx >= 0
      ? `Tokens rotados y cifrados con AES-256-GCM. Expira en ${Math.round(params.expiresIn / 60)} minutos.`
      : `Autorización inicial completada. Credenciales cifradas guardadas.`);

  const auditEntry: AuditEntry = {
    timestamp: now,
    action,
    details,
  };

  if (existingIdx >= 0) {
    const existing = db.tokens[existingIdx];
    const updatedRecord: StoredTokenRecord = {
      ...existing,
      nickname: params.nickname || existing.nickname,
      email: params.email || existing.email,
      supabaseUserId: params.supabaseUserId || existing.supabaseUserId,
      supabaseUserEmail: params.supabaseUserEmail || existing.supabaseUserEmail,
      siteId: params.siteId || existing.siteId,
      country: params.country || existing.country,
      tokenType: params.tokenType,
      expiresIn: params.expiresIn,
      expiresAt,
      scope: params.scope,
      encryptedAccessToken,
      encryptedRefreshToken,
      updatedAt: now,
      lastRefreshedAt: action === 'TOKEN_REFRESH' ? now : existing.lastRefreshedAt,
      status: 'active',
      refreshCount: action === 'TOKEN_REFRESH' ? existing.refreshCount + 1 : existing.refreshCount,
      auditLogs: [auditEntry, ...existing.auditLogs].slice(0, 50),
      rawMetadata: params.rawMetadata || existing.rawMetadata,
    };
    db.tokens[existingIdx] = updatedRecord;
    saveDb(db);
    return updatedRecord;
  } else {
    const id = `meli_${params.userId}_${Date.now()}`;
    const newRecord: StoredTokenRecord = {
      id,
      userId: params.userId,
      nickname: params.nickname || `Usuario ${params.userId}`,
      email: params.email,
      supabaseUserId: params.supabaseUserId,
      supabaseUserEmail: params.supabaseUserEmail,
      siteId: params.siteId,
      country: params.country,
      tokenType: params.tokenType,
      expiresIn: params.expiresIn,
      expiresAt,
      scope: params.scope,
      encryptedAccessToken,
      encryptedRefreshToken,
      createdAt: now,
      updatedAt: now,
      status: 'active',
      refreshCount: 0,
      auditLogs: [auditEntry],
      rawMetadata: params.rawMetadata,
    };
    db.tokens.unshift(newRecord);
    saveDb(db);
    return newRecord;
  }
}

/**
 * Return all token records.
 * If masked=true, access_token and refresh_token are masked strings.
 */
export function getAllTokens(masked = true) {
  const db = getDb();
  const now = Date.now();

  return db.tokens.map((token) => {
    const isExpired = now >= token.expiresAt;
    const effectiveStatus = token.status === 'revoked' ? 'revoked' : isExpired ? 'expired' : 'active';
    const secondsRemaining = Math.max(0, Math.floor((token.expiresAt - now) / 1000));

    if (masked) {
      return {
        id: token.id,
        userId: token.userId,
        nickname: token.nickname,
        email: token.email,
        supabaseUserId: token.supabaseUserId,
        supabaseUserEmail: token.supabaseUserEmail,
        siteId: token.siteId,
        country: token.country,
        tokenType: token.tokenType,
        expiresIn: token.expiresIn,
        expiresAt: token.expiresAt,
        secondsRemaining,
        scope: token.scope,
        status: effectiveStatus,
        refreshCount: token.refreshCount,
        createdAt: token.createdAt,
        updatedAt: token.updatedAt,
        lastRefreshedAt: token.lastRefreshedAt,
        auditLogs: token.auditLogs,
        // Crypto proofs
        encryption: {
          algorithm: token.encryptedAccessToken.algorithm,
          accessTokenIv: token.encryptedAccessToken.iv,
          accessTokenTag: token.encryptedAccessToken.tag,
          accessTokenCiphertextLength: token.encryptedAccessToken.data.length,
          refreshTokenIv: token.encryptedRefreshToken.iv,
          refreshTokenTag: token.encryptedRefreshToken.tag,
        },
        maskedAccessToken: maskToken(decryptData(token.encryptedAccessToken)),
        maskedRefreshToken: maskToken(decryptData(token.encryptedRefreshToken)),
      };
    }

    return {
      ...token,
      status: effectiveStatus,
      secondsRemaining,
      decryptedAccessToken: decryptData(token.encryptedAccessToken),
      decryptedRefreshToken: decryptData(token.encryptedRefreshToken),
    };
  });
}

/**
 * Retrieve decrypted tokens for a specific record ID
 */
export function getTokenDecrypted(id: string) {
  const db = getDb();
  const record = db.tokens.find((t) => t.id === id || String(t.userId) === String(id));
  if (!record) return null;

  return {
    ...record,
    accessToken: decryptData(record.encryptedAccessToken),
    refreshToken: decryptData(record.encryptedRefreshToken),
  };
}

/**
 * Delete or revoke a token record
 */
export function removeToken(id: string): boolean {
  const db = getDb();
  const initialLen = db.tokens.length;
  db.tokens = db.tokens.filter((t) => t.id !== id && String(t.userId) !== String(id));
  if (db.tokens.length !== initialLen) {
    saveDb(db);
    return true;
  }
  return false;
}

/**
 * Add an audit entry to an existing token
 */
export function addAuditLog(id: string, action: AuditEntry['action'], details: string): void {
  const db = getDb();
  const record = db.tokens.find((t) => t.id === id || String(t.userId) === String(id));
  if (record) {
    record.auditLogs.unshift({
      timestamp: Date.now(),
      action,
      details,
    });
    if (record.auditLogs.length > 50) {
      record.auditLogs = record.auditLogs.slice(0, 50);
    }
    record.updatedAt = Date.now();
    saveDb(db);
  }
}

/**
 * Get current App Settings
 */
export function getAppSettings(): {
  clientId: string;
  hasClientSecret: boolean;
  clientSecretMasked: string;
  defaultCountry: string;
  customRedirectUri?: string;
} {
  const db = getDb();
  let secret = '';
  if (db.settings.encryptedClientSecret) {
    try {
      secret = decryptData(db.settings.encryptedClientSecret);
    } catch {
      secret = '';
    }
  }

  return {
    clientId: db.settings.clientId || '',
    hasClientSecret: Boolean(secret),
    clientSecretMasked: secret ? maskToken(secret) : '',
    defaultCountry: db.settings.defaultCountry || 'ar',
    customRedirectUri: db.settings.customRedirectUri,
  };
}

/**
 * Get raw client secret for backend OAuth calls
 */
export function getRawClientCredentials(): {
  clientId: string;
  clientSecret: string;
  country: string;
  customRedirectUri?: string;
} {
  const db = getDb();
  let secret = '';
  if (db.settings.encryptedClientSecret) {
    try {
      secret = decryptData(db.settings.encryptedClientSecret);
    } catch {
      secret = '';
    }
  }

  return {
    clientId: db.settings.clientId || process.env.MELI_CLIENT_ID || '',
    clientSecret: secret || process.env.MELI_CLIENT_SECRET || '',
    country: db.settings.defaultCountry || process.env.MELI_COUNTRY || 'ar',
    customRedirectUri: db.settings.customRedirectUri,
  };
}

export interface SupabaseCredentials {
  url: string;
  anonKey: string;      // Safe public key for browser
  serviceKey: string;   // Secret service_role key strictly for backend
  key: string;          // Effective key for backend (prefers serviceKey, falls back to anonKey)
  isConfigured: boolean;
}

/**
 * Get Supabase credentials separating public anon key and private service_role key
 */
export function getRawSupabaseCredentials(): SupabaseCredentials {
  const db = getDb();
  let dbKey = '';
  if (db.settings.encryptedSupabaseKey) {
    try {
      dbKey = decryptData(db.settings.encryptedSupabaseKey);
    } catch {
      dbKey = '';
    }
  }

  const url = process.env.SUPABASE_URL || db.settings.supabaseUrl || '';
  const serviceKey =
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_SECRET_KEY ||
    '';
  const anonKey =
    process.env.SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_ANON_KEY ||
    process.env.SUPABASE_PUBLIC_KEY ||
    (!serviceKey ? dbKey : '') ||
    process.env.SUPABASE_KEY ||
    '';
  const effectiveBackendKey = serviceKey || dbKey || anonKey || '';

  return {
    url,
    anonKey,
    serviceKey,
    key: effectiveBackendKey,
    isConfigured: Boolean(url && (effectiveBackendKey || anonKey)),
  };
}

export interface OneTimeAuthTicket {
  ticket: string;
  userId: string | number;
  nickname: string;
  email: string;
  tokenHash?: string;
  tempPassword?: string;
  isExistingUser: boolean;
  createdAt: number;
}

const oneTimeTickets = new Map<string, OneTimeAuthTicket>();

/**
 * Issues a single-use opaque ticket valid for 60 seconds (prevents leaking credentials in URLs or postMessage)
 */
export function issueAuthTicket(payload: Omit<OneTimeAuthTicket, 'ticket' | 'createdAt'>): string {
  const now = Date.now();
  // Prune expired tickets
  for (const [key, t] of oneTimeTickets.entries()) {
    if (now - t.createdAt > 60000) {
      oneTimeTickets.delete(key);
    }
  }
  // Generate a random ticket string
  const ticket = Math.random().toString(36).substring(2) + Date.now().toString(36) + Math.random().toString(36).substring(2);
  oneTimeTickets.set(ticket, {
    ...payload,
    ticket,
    createdAt: now,
  });
  return ticket;
}

/**
 * Claims and consumes an auth ticket once. Returns null if invalid or expired.
 */
export function claimAuthTicket(ticket: string): OneTimeAuthTicket | null {
  if (!ticket || typeof ticket !== 'string') return null;
  const found = oneTimeTickets.get(ticket);
  if (!found) return null;
  oneTimeTickets.delete(ticket); // single use only!
  if (Date.now() - found.createdAt > 60000) {
    return null;
  }
  return found;
}


/**
 * Update App Settings
 */
export function updateAppSettings(params: {
  clientId?: string;
  clientSecret?: string;
  defaultCountry?: string;
  customRedirectUri?: string;
  supabaseUrl?: string;
  supabaseKey?: string;
}): void {
  const db = getDb();
  if (params.clientId !== undefined) {
    db.settings.clientId = params.clientId.trim();
  }
  if (params.clientSecret !== undefined && params.clientSecret.trim() !== '') {
    db.settings.encryptedClientSecret = encryptData(params.clientSecret.trim());
  }
  if (params.defaultCountry !== undefined) {
    db.settings.defaultCountry = params.defaultCountry;
  }
  if (params.customRedirectUri !== undefined) {
    db.settings.customRedirectUri = params.customRedirectUri.trim();
  }
  if (params.supabaseUrl !== undefined) {
    db.settings.supabaseUrl = params.supabaseUrl.trim();
  }
  if (params.supabaseKey !== undefined && params.supabaseKey.trim() !== '') {
    db.settings.encryptedSupabaseKey = encryptData(params.supabaseKey.trim());
  }
  saveDb(db);
}
