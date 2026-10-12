import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

// Secure key directory
const DATA_DIR = path.resolve(process.cwd(), '.data');
const KEY_FILE = path.join(DATA_DIR, '.master_key');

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

/**
 * Derives or loads a 32-byte master encryption key
 */
function getMasterKey(): Buffer {
  // If user provided a DB_ENCRYPTION_KEY env var
  if (process.env.DB_ENCRYPTION_KEY && process.env.DB_ENCRYPTION_KEY.trim() !== '') {
    const envKey = process.env.DB_ENCRYPTION_KEY.trim();
    if (envKey.length === 64 && /^[0-9a-fA-F]+$/.test(envKey)) {
      return Buffer.from(envKey, 'hex');
    }
    // Derive 32 bytes from passphrase using PBKDF2
    return crypto.pbkdf2Sync(envKey, PBKDF2_SALT, PBKDF2_ITERATIONS, 32, 'sha256');
  }

  // Ensure .data directory exists
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }

  // If a persistent master key file exists
  if (fs.existsSync(KEY_FILE)) {
    const stored = fs.readFileSync(KEY_FILE, 'utf8').trim();
    if (stored.length === 64) {
      return Buffer.from(stored, 'hex');
    }
  }

  // Generate a brand new 256-bit cryptographically secure key and save
  const newKey = crypto.randomBytes(32);
  fs.writeFileSync(KEY_FILE, newKey.toString('hex'), { mode: 0o600 });
  return newKey;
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
