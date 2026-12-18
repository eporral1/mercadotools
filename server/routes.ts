import { Router, Request, Response } from 'express';
import path from 'path';
import {
  getAppSettings,
  updateAppSettings,
  getAllTokens,
  getTokenDecrypted,
  removeToken,
  registerOAuthState,
  consumeOAuthState,
  getRawClientCredentials,
  getRawSupabaseCredentials,
  claimAuthTicket,
  getDb,
  saveDb,
} from './db.js';
import {
  deleteSupabaseUser,
  deleteMeliTokensFromSupabase,
  getDecryptedTokenFromSupabase,
} from './supabase.js';
import {
  MELI_COUNTRIES,
  buildAuthUrl,
  exchangeCodeForTokens,
  refreshMercadoLibreToken,
  executeMeLiApiCall,
  createSimulatedToken,
  getSellerDashboardData,
  updateSellerProduct,
  answerQuestion,
} from './meli.js';
import { generateRandomToken, decryptData, decryptFromString } from './crypto.js';
import { generatePhpCode } from './phpTemplate.js';

export const apiRouter = Router();

/**
 * Computes canonical redirect URI
 */
export function getCanonicalRedirectUri(req: Request): string {
  const settings = getAppSettings();
  if (settings.customRedirectUri && settings.customRedirectUri.trim() !== '') {
    return settings.customRedirectUri.trim();
  }

  // App URL from runtime environment if present
  if (process.env.APP_URL && process.env.APP_URL.trim() !== '') {
    const base = process.env.APP_URL.replace(/\/+$/, '');
    return `${base}/auth/callback`;
  }

  // Fallback to request host
  const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
  const host = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:3000';
  return `${protocol}://${host}/auth/callback`;
}

/**
 * Verifies if request has a valid Supabase bearer token and returns user
 */
async function getAuthenticatedUser(req: Request) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.substring(7).trim();
  if (!token) return null;

  const { url, key, isConfigured } = getRawSupabaseCredentials();
  if (!isConfigured) return null;

  try {
    const { createClient } = await import('@supabase/supabase-js');
    const supabase = createClient(url, key);
    const { data: { user }, error } = await supabase.auth.getUser(token);
    if (error || !user) return null;
    return user;
  } catch {
    return null;
  }
}

/**
 * Verifies if request has a valid Supabase bearer token with role: 'admin'
 * Strictly relies on server-controlled app_metadata or server env whitelist.
 * NEVER trusts client-writable user_metadata.
 */
async function isCallerAdmin(req: Request): Promise<boolean> {
  const user = await getAuthenticatedUser(req);
  if (!user) return false;

  // 1. Check server-controlled app_metadata ONLY
  if (user.app_metadata && (user.app_metadata.role === 'admin' || user.app_metadata.is_admin === true)) {
    return true;
  }

  // 2. Check server-side admin email whitelist in environment variables
  const adminWhitelist = process.env.ADMIN_EMAILS || process.env.ADMIN_EMAIL || '';
  if (adminWhitelist && user.email) {
    const list = adminWhitelist.split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);
    if (list.includes(user.email.toLowerCase())) {
      return true;
    }
  }

  // user_metadata is intentionally IGNORED to prevent client-side privilege escalation
  return false;
}


/**
 * Root API endpoint
 */
apiRouter.get('/', (_req: Request, res: Response) => {
  res.json({ ok: true, message: 'Mercado Libre WhatsApp Notifier API' });
});

/**
 * Status endpoint
 */
apiRouter.get('/status', (req: Request, res: Response) => {
  const tokens = getAllTokens(true);
  const activeCount = tokens.filter((t) => t.status === 'active').length;
  const expiredCount = tokens.filter((t) => t.status === 'expired').length;
  const settings = getAppSettings();

  res.json({
    ok: true,
    serverTime: Date.now(),
    stats: {
      totalTokens: tokens.length,
      activeTokens: activeCount,
      expiredTokens: expiredCount,
    },
    config: {
      hasClientId: Boolean(settings.clientId),
      hasClientSecret: settings.hasClientSecret,
      defaultCountry: settings.defaultCountry,
    },
  });
});

/**
 * Get Configuration (Public details only for non-admin, technical config for admin)
 */
apiRouter.get('/config', async (req: Request, res: Response) => {
  const settings = getAppSettings();
  const canonicalRedirectUri = getCanonicalRedirectUri(req);
  const runtimeAppUrl = process.env.APP_URL || '';
  const supabaseCreds = getRawSupabaseCredentials();
  const isAdmin = await isCallerAdmin(req);

  res.json({
    clientId: settings.clientId,
    hasClientSecret: settings.hasClientSecret,
    clientSecretMasked: isAdmin ? settings.clientSecretMasked : '',
    defaultCountry: settings.defaultCountry,
    customRedirectUri: isAdmin ? (settings.customRedirectUri || '') : '',
    canonicalRedirectUri,
    runtimeAppUrl,
    countries: Object.values(MELI_COUNTRIES),
    supabaseUrl: isAdmin ? supabaseCreds.url : '',
    hasSupabaseKey: isAdmin ? Boolean(supabaseCreds.key) : false,
    isSupabaseConfigured: supabaseCreds.isConfigured,
  });
});

/**
 * Update Configuration (Admin Only)
 */
apiRouter.post('/config', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const {
    clientId,
    clientSecret,
    defaultCountry,
    customRedirectUri,
    supabaseUrl,
    supabaseKey,
  } = req.body;

  updateAppSettings({
    clientId,
    clientSecret,
    defaultCountry,
    customRedirectUri,
    supabaseUrl,
    supabaseKey,
  });

  res.json({
    success: true,
    message: 'Configuración actualizada y credenciales cifradas correctamente.',
  });
});

/**
 * Sandbox / Mock Authorization (Admin Only)
 */
apiRouter.post('/auth/simulate', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const { country = 'ar', nickname } = req.body;
  const tokenRecord = createSimulatedToken(country, nickname);

  res.json({
    success: true,
    message: 'Cuenta de prueba simulada creada con tokens cifrados en base de datos.',
    recordId: tokenRecord.id,
    userId: tokenRecord.userId,
  });
});

/**
 * Seller Store Endpoints (Protected: requires authenticated user and verified ownership)
 */
apiRouter.get('/seller/dashboard', async (req: Request, res: Response) => {
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para ver el panel de vendedor' });
  }

  const isAdmin = await isCallerAdmin(req);
  const tokenId = (req.query.tokenId as string) || '';

  try {
    const tokens = getAllTokens(false);
    let targetToken = null;
    if (tokenId) {
      targetToken = tokens.find((t) => t.id === tokenId);
    } else {
      const verifiedEmail = (authUser.email || '').toLowerCase().trim();
      targetToken = tokens.find((t) =>
        (t.supabaseUserId && t.supabaseUserId === authUser.id) ||
        (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
        (t.email && t.email.toLowerCase() === verifiedEmail)
      );
      if (!targetToken && isAdmin && tokens.length > 0) {
        targetToken = tokens[0];
      }
    }

    if (!targetToken) {
      return res.status(404).json({ error: 'No se encontró cuenta de Mercado Libre vinculada a tu usuario' });
    }

    if (!isAdmin) {
      const verifiedEmail = (authUser.email || '').toLowerCase().trim();
      const isOwner = (targetToken.supabaseUserId && targetToken.supabaseUserId === authUser.id) ||
                      (targetToken.supabaseUserEmail && targetToken.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
                      (targetToken.email && targetToken.email.toLowerCase() === verifiedEmail);
      if (!isOwner) {
        return res.status(403).json({ error: 'No tienes autorización para acceder a los datos de esta tienda' });
      }
    }

    const data = await getSellerDashboardData(targetToken.id);
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

apiRouter.patch('/seller/products/:productId', async (req: Request, res: Response) => {
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para gestionar productos' });
  }

  const isAdmin = await isCallerAdmin(req);
  try {
    const { productId } = req.params;
    const { tokenId, price, status, available_quantity } = req.body;
    if (!tokenId) {
      return res.status(400).json({ error: 'Falta tokenId' });
    }

    if (!isAdmin) {
      const tokens = getAllTokens(false);
      const targetToken = tokens.find((t) => t.id === tokenId);
      const verifiedEmail = (authUser.email || '').toLowerCase().trim();
      const isOwner = targetToken && (
        (targetToken.supabaseUserId && targetToken.supabaseUserId === authUser.id) ||
        (targetToken.supabaseUserEmail && targetToken.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
        (targetToken.email && targetToken.email.toLowerCase() === verifiedEmail)
      );
      if (!isOwner) {
        return res.status(403).json({ error: 'No tienes autorización para modificar productos de esta tienda' });
      }
    }

    const updated = await updateSellerProduct(tokenId, productId, {
      price,
      status,
      available_quantity,
    });
    res.json({ success: true, product: updated });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

apiRouter.post('/seller/questions/:questionId/answer', async (req: Request, res: Response) => {
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para responder preguntas' });
  }

  const isAdmin = await isCallerAdmin(req);
  try {
    const { questionId } = req.params;
    const { tokenId, answer } = req.body;
    if (!tokenId) {
      return res.status(400).json({ error: 'Falta tokenId' });
    }

    if (!isAdmin) {
      const tokens = getAllTokens(false);
      const targetToken = tokens.find((t) => t.id === tokenId);
      const verifiedEmail = (authUser.email || '').toLowerCase().trim();
      const isOwner = targetToken && (
        (targetToken.supabaseUserId && targetToken.supabaseUserId === authUser.id) ||
        (targetToken.supabaseUserEmail && targetToken.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
        (targetToken.email && targetToken.email.toLowerCase() === verifiedEmail)
      );
      if (!isOwner) {
        return res.status(403).json({ error: 'No tienes autorización para responder preguntas de esta tienda' });
      }
    }

    const answered = await answerQuestion(tokenId, questionId, answer);
    res.json({ success: true, question: answered });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});


/**
 * List all tokens - requires admin verification
 */
apiRouter.get('/tokens', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const includeDecrypted = req.query.decrypted === 'true';
  const tokens = getAllTokens(!includeDecrypted);
  res.json({ tokens });
});

/**
 * Get database file location and storage details (Admin Only)
 */
apiRouter.get('/database', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado' });
  }
  const db = getDb();
  const filePath = path.resolve(process.cwd(), '.data/meli_secure_store.json');
  res.json({
    filePath,
    storageType: 'Persistent JSON Store with Atomic ACID Transactions and AES-256-GCM Encryption',
    encryptionAlgorithm: 'aes-256-gcm',
    totalRecords: db.tokens.length,
    lastUpdated: new Date(db.lastUpdated).toISOString(),
    tokensStored: db.tokens.map((t) => ({
      userId: t.userId,
      nickname: t.nickname,
      siteId: t.siteId,
      expiresAt: new Date(t.expiresAt).toISOString(),
      encryptedAccessToken: {
        iv: t.encryptedAccessToken.iv,
        tag: t.encryptedAccessToken.tag,
        ciphertextPreview: t.encryptedAccessToken.data.slice(0, 30) + '...',
      },
      encryptedRefreshToken: {
        iv: t.encryptedRefreshToken.iv,
        tag: t.encryptedRefreshToken.tag,
        ciphertextPreview: t.encryptedRefreshToken.data.slice(0, 30) + '...',
      },
    })),
  });
});

/**
 * Delete all tokens (Admin Only)
 */
apiRouter.delete('/tokens', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado' });
  }
  const all = getAllTokens(false);
  all.forEach((t) => removeToken(t.id));
  res.json({ success: true, message: 'Todos los registros eliminados.' });
});

/**
 * Refresh a token (Admin Only)
 */
apiRouter.post('/tokens/:id/refresh', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const { id } = req.params;
  const result = await refreshMercadoLibreToken(id);

  if (!result.success) {
    return res.status(400).json({ error: result.error });
  }

  res.json({
    success: true,
    message: 'Token renovado y rotado exitosamente con Mercado Libre.',
    data: result.data,
  });
});

/**
 * Test Mercado Libre API with stored token (Admin Only)
 */
apiRouter.post('/tokens/:id/test-api', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const { id } = req.params;
  const endpoint = (req.body.endpoint as string) || '/users/me';

  const result = await executeMeLiApiCall({
    tokenId: id,
    endpoint,
  });

  res.json(result);
});

/**
 * Decrypt token for security inspection & audit (Admin Only)
 */
apiRouter.post('/tokens/:id/inspect-crypto', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const { id } = req.params;
  const decrypted = getTokenDecrypted(id);

  if (!decrypted) {
    return res.status(404).json({ error: 'Token no encontrado' });
  }

  res.json({
    id: decrypted.id,
    userId: decrypted.userId,
    nickname: decrypted.nickname,
    rawEncryptedPayload: {
      accessToken: decrypted.encryptedAccessToken,
      refreshToken: decrypted.encryptedRefreshToken,
    },
    decryptedPreview: {
      accessToken: decrypted.accessToken,
      refreshToken: decrypted.refreshToken,
      tokenType: decrypted.tokenType,
      expiresAt: new Date(decrypted.expiresAt).toISOString(),
    },
  });
});

/**
 * Delete token from DB (Admin Only)
 */
apiRouter.delete('/tokens/:id', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const { id } = req.params;
  const removed = removeToken(id);

  if (!removed) {
    return res.status(404).json({ error: 'Registro no encontrado' });
  }

  res.json({ success: true, message: 'Credencial eliminada de la base de datos.' });
});

/**
 * Download PHP Implementation Script (Admin Only)
 */
apiRouter.get('/export/php', async (req: Request, res: Response) => {
  const isAdmin = await isCallerAdmin(req);
  if (!isAdmin) {
    return res.status(403).json({ error: 'Acceso denegado: se requieren permisos de administrador' });
  }

  const creds = getRawClientCredentials();
  const redirectUri = getCanonicalRedirectUri(req);

  const phpCode = generatePhpCode({
    clientId: creds.clientId,
    clientSecret: creds.clientSecret,
    redirectUri,
    country: creds.country,
  });

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="mercadolibre_oauth_secure.php"');
  res.send(phpCode);
});
