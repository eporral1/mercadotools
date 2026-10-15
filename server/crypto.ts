import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import os from 'os';

// Determine safe data directory (checks local .data or uses os.tmpdir)
function getSafeDataDir(): string {
  const localDataDir = path.resolve(process.cwd(), '.data');
  if (fs.existsSync(localDataDir)) {
    return localDataDir;
  }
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

// Algorithm specifications
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits recommended for GCM
const AUTH_TAG_LENGTH = 16; // 128 bits
const PBKDF2_SALT = 'meli-oauth-secure-salt-v1';
const PBKDF2_ITERATIONS = 100000;

export interface EncryptedPayload {
  iv: string; // hex
  tag: string; // hex (auth tag)
  data: string; // hex (ciphertext)
  algorithm: string;
}

let cachedMasterKey: Buffer | null = null;

/**
 * Derives or loads a 32-byte master encryption key
 */
function getMasterKey(): Buffer {
  if (cachedMasterKey) return cachedMasterKey;

  // If user provided a DB_ENCRYPTION_KEY env var
  if (process.env.DB_ENCRYPTION_KEY && process.env.DB_ENCRYPTION_KEY.trim() !== '') {
    const envKey = process.env.DB_ENCRYPTION_KEY.trim();
    if (envKey.length === 64 && /^[0-9a-fA-F]+$/.test(envKey)) {
      cachedMasterKey = Buffer.from(envKey, 'hex');
      return cachedMasterKey;
    }
    // Derive 32 bytes from passphrase using PBKDF2
    cachedMasterKey = crypto.pbkdf2Sync(envKey, PBKDF2_SALT, PBKDF2_ITERATIONS, 32, 'sha256');
    return cachedMasterKey;
  }

  const dataDir = getSafeDataDir();
  const keyFile = path.join(dataDir, '.master_key');

  // If a persistent master key file exists
  try {
    if (fs.existsSync(keyFile)) {
      const stored = fs.readFileSync(keyFile, 'utf8').trim();
      if (stored.length === 64) {
        cachedMasterKey = Buffer.from(stored, 'hex');
        return cachedMasterKey;
      }
    }
  } catch {
    // Ignore read errors
  }

  // Generate a brand new 256-bit cryptographically secure key
  const newKey = crypto.randomBytes(32);
  cachedMasterKey = newKey;

  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    }
    fs.writeFileSync(keyFile, newKey.toString('hex'), { mode: 0o600 });
  } catch {
    // If running in a read-only serverless filesystem, keep in memory without failing
  }

  return cachedMasterKey;
}

/**
 * Encrypt plaintext using AES-256-GCM with unique IV
 */
export function encryptData(plaintext: unknown): EncryptedPayload {
  const safeText = plaintext != null ? String(plaintext) : '';
  const key = getMasterKey();
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  let encrypted = cipher.update(safeText, 'utf8', 'hex');
  encrypted += cipher.final('hex');

  const authTag = cipher.getAuthTag().toString('hex');

  return {
    iv: iv.toString('hex'),
    tag: authTag,
    data: encrypted,
    algorithm: ALGORITHM,
  };
}

/**
 * Decrypt AES-256-GCM payload and verify authentication tag
 */
export function decryptData(payload: EncryptedPayload | null | undefined): string {
  if (!payload || !payload.iv || !payload.tag || payload.data == null) {
    return '';
  }
  try {
    const key = getMasterKey();
    const iv = Buffer.from(payload.iv, 'hex');
    const tag = Buffer.from(payload.tag, 'hex');

    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH,
    });

    decipher.setAuthTag(tag);

    let decrypted = decipher.update(String(payload.data), 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    return decrypted;
  } catch (err) {
    console.error('Decryption error:', err);
    return '';
  }
}

/**
 * Generate a cryptographically secure random token (e.g. for CSRF state)
 */
export function generateRandomToken(bytes: number = 24): string {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Masks a token for safe UI display (e.g. "APP_USR-512...XXXXX")
 */
export function maskToken(token: unknown): string {
  if (!token || typeof token !== 'string') return '—';
  if (token.length <= 12) return '••••••••';
  const prefix = token.slice(0, 10);
  const suffix = token.slice(-5);
  return `${prefix}••••••••${suffix}`;
}

/**
 * Encrypts a string to a self-contained string format: enc:gcm:iv:tag:data
 */
export function encryptToString(plaintext: unknown): string {
  if (plaintext == null || plaintext === '') return '';
  const payload = encryptData(plaintext);
  return `enc:gcm:${payload.iv}:${payload.tag}:${payload.data}`;
}

/**
 * Decrypts a string created by encryptToString. If not encrypted, returns as is.
 */
export function decryptFromString(ciphertext: string | null | undefined): string {
  if (!ciphertext || typeof ciphertext !== 'string') return '';
  if (!ciphertext.startsWith('enc:gcm:')) {
    return ciphertext;
  }
  const parts = ciphertext.split(':');
  if (parts.length !== 5) return ciphertext;
  const [, , iv, tag, data] = parts;
  return decryptData({ iv, tag, data, algorithm: ALGORITHM });
}

/**
 * Creates a compact, base64url-encoded encrypted token with timestamp (tamper-proof via AES-256-GCM)
 */
export function createCompactToken(payload: Record<string, unknown>): string {
  const masterKey = getMasterKey();
  const iv = crypto.randomBytes(IV_LENGTH);
  const json = JSON.stringify({ ...payload, _iat: Date.now() });
  const cipher = crypto.createCipheriv(ALGORITHM, masterKey, iv);
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}

/**
 * Verifies and decrypts a compact token. Returns null if invalid, tampered, or expired.
 */
export function verifyCompactToken<T = any>(token: string, maxAgeMs = 15 * 60 * 1000): T | null {
  if (!token || typeof token !== 'string') return null;
  try {
    const masterKey = getMasterKey();
    const buf = Buffer.from(token, 'base64url');
    if (buf.length < IV_LENGTH + AUTH_TAG_LENGTH) return null;
    const iv = buf.subarray(0, IV_LENGTH);
    const tag = buf.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LENGTH);
    const ciphertext = buf.subarray(IV_LENGTH + AUTH_TAG_LENGTH);
    const decipher = crypto.createDecipheriv(ALGORITHM, masterKey, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(decrypted);
    if (parsed._iat && Date.now() - parsed._iat > maxAgeMs) {
      return null;
    }
    return parsed as T;
  } catch {
    return null;
  }
}
