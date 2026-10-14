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
  getDb,
  saveDb,
} from './db.js';
import {
  deleteSupabaseUser,
  deleteMeliTokensFromSupabase,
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
import { generateRandomToken, decryptData } from './crypto.js';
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
 */
async function isCallerAdmin(req: Request): Promise<boolean> {
  const user = await getAuthenticatedUser(req);
  if (!user) return false;

  return Boolean(
    (user.app_metadata && (user.app_metadata.role === 'admin' || user.app_metadata.is_admin === true)) ||
    (user.user_metadata && (user.user_metadata.role === 'admin' || user.user_metadata.is_admin === true))
  );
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
 * Safe User Profile endpoint for /admin
 * Exposes ONLY user info (NO tokens, NO client secrets, NO keys)
 * Can be filtered by Supabase userEmail or userId
 */
apiRouter.get('/user/profile', async (req: Request, res: Response) => {
  const userEmail = (req.query.userEmail as string || req.query.email as string || '').toLowerCase().trim();
  const userId = (req.query.userId as string || '').trim();

  // If no email or userId is specified, do not leak any profile
  if (!userEmail && !userId) {
    return res.json({ connected: false, user: null });
  }

  let matched = null;
  const tokens = getAllTokens(false);
  if (tokens && tokens.length > 0) {
    if (userEmail) {
      matched = tokens.find((t) => 
        (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === userEmail) ||
        (t.email && t.email.toLowerCase() === userEmail)
      );
    } else if (userId) {
      matched = tokens.find((t) => String(t.supabaseUserId) === String(userId) || String(t.userId) === String(userId));
    }
  }

  // If not in local memory, check Supabase table meli_token / meli_tokens
  if (!matched) {
    const { url, key, isConfigured } = getRawSupabaseCredentials();
    if (isConfigured) {
      try {
        const { createClient } = await import('@supabase/supabase-js');
        const supabase = createClient(url, key);
        const tables = ['meli_token', 'meli_tokens'];
        for (const table of tables) {
          try {
            let q = supabase.from(table).select('*');
            if (userEmail) {
              q = q.eq('email', userEmail);
            } else if (userId) {
              q = q.eq('user_id', userId);
            }
            const { data: meliRows, error } = await q.limit(1);
            if (!error && meliRows && meliRows.length > 0) {
              const row = meliRows[0];
              matched = {
                userId: row.user_id,
                nickname: row.nickname,
                email: row.email,
                country: row.pais ? row.pais.toLowerCase() : 'ar',
                siteId: row.pais === 'AR' ? 'MLA' : (row.pais ? `ML${row.pais.toUpperCase()}` : 'MLA'),
                telefono: row.telefono || '',
                active: row.active !== undefined ? Boolean(row.active) : true,
                createdAt: new Date(row.created_at || Date.now()).getTime(),
                updatedAt: new Date(row.updated_at || Date.now()).getTime(),
              };
              break;
            }
          } catch {
            // Check next table
          }
        }
      } catch (err) {
        console.warn('Error fetching meli_token from Supabase:', err);
      }
    }
  }

  if (!matched) {
    return res.json({ connected: false, user: null });
  }

  // Get telefono and active from DB record or Supabase meli_token / meli_tokens table
  let telefono = (matched as any).telefono || '';
  let activeState = (matched as any).active !== undefined ? Boolean((matched as any).active) : true;

  const { url, key, isConfigured } = getRawSupabaseCredentials();
  if (isConfigured && matched.userId) {
    try {
      const { createClient } = await import('@supabase/supabase-js');
      const supabase = createClient(url, key);
      const tables = ['meli_token', 'meli_tokens'];
      for (const table of tables) {
        try {
          const { data: meliRow, error } = await supabase
            .from(table)
            .select('telefono, active')
            .eq('user_id', matched.userId)
            .maybeSingle();
          if (!error && meliRow) {
            if (meliRow.telefono) {
              telefono = meliRow.telefono;
            }
            if (meliRow.active !== undefined && meliRow.active !== null) {
              activeState = Boolean(meliRow.active);
            }
            break;
          }
        } catch {}
      }
    } catch (sbErr) {
      console.warn('Error reading telefono/active from Supabase meli_token:', sbErr);
    }
  }

  const isReady = Boolean(telefono && telefono.trim().length >= 6);

  res.json({
    connected: true,
    user: {
      userId: matched.userId,
      nickname: matched.nickname || `Usuario ${matched.userId}`,
      email: matched.email || (matched as any).supabaseUserEmail || '',
      country: matched.country || 'ar',
      siteId: matched.siteId || 'MLA',
      status: 'active',
      telefono: telefono || null,
      active: activeState,
      isReady,
      connectedAt: matched.createdAt || (matched as any).updatedAt || Date.now(),
    },
  });
});

/**
 * Save / Update WhatsApp phone number for notifications in meli_token / meli_tokens
 */
apiRouter.post('/user/phone', async (req: Request, res: Response) => {
  const { meliUserId, userEmail, telefono } = req.body;
  if (!telefono || typeof telefono !== 'string' || telefono.trim().length < 6) {
    return res.status(400).json({ error: 'Por favor ingresa un número de teléfono válido con código de país (ej: +54 9 11 1234-5678)' });
  }

  const cleanPhone = telefono.trim();
  const db = getDb();
  let tokenRecord = null;
  if (meliUserId) {
    tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  }
  if (!tokenRecord && userEmail) {
    const cleanEmail = String(userEmail).toLowerCase().trim();
    tokenRecord = db.tokens.find((t) => 
      (t.email && t.email.toLowerCase() === cleanEmail) ||
      (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === cleanEmail)
    );
  }

  if (tokenRecord) {
    tokenRecord.telefono = cleanPhone;
    if (tokenRecord.active === undefined) {
      tokenRecord.active = true;
    }
    tokenRecord.updatedAt = Date.now();
    saveDb(db);
  }

  // Save to Supabase tables meli_token & meli_tokens in column telefono
  const { url, key, isConfigured } = getRawSupabaseCredentials();
  if (isConfigured) {
    try {
      const { createClient } = await import('@supabase/supabase-js');
      const supabase = createClient(url, key);
      const tables = ['meli_token', 'meli_tokens'];
      for (const table of tables) {
        try {
          let q = supabase.from(table).update({
            telefono: cleanPhone,
            active: tokenRecord?.active !== undefined ? tokenRecord.active : true,
            updated_at: new Date().toISOString(),
          });
          if (meliUserId) {
            q = q.eq('user_id', meliUserId);
          } else if (userEmail) {
            q = q.eq('email', userEmail);
          }
          await q;
        } catch {}
      }
      console.log(`[Supabase] Teléfono guardado en meli_token/meli_tokens: ${cleanPhone}`);
    } catch (sbErr) {
      console.warn('Error saving telefono to Supabase meli_token:', sbErr);
    }
  }

  res.json({
    success: true,
    message: 'Número de WhatsApp guardado exitosamente. Tu cuenta ya está lista para recibir notificaciones.',
    telefono: cleanPhone,
    active: tokenRecord?.active !== undefined ? tokenRecord.active : true,
  });
});

/**
 * Toggle notifications (active/inactive) in meli_token / meli_tokens
 */
apiRouter.post('/user/active', async (req: Request, res: Response) => {
  const { meliUserId, userEmail, active } = req.body;
  if (typeof active !== 'boolean') {
    return res.status(400).json({ error: 'El parámetro active debe ser true o false' });
  }

  const db = getDb();
  let tokenRecord = null;
  if (meliUserId) {
    tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  }
  if (!tokenRecord && userEmail) {
    const cleanEmail = String(userEmail).toLowerCase().trim();
    tokenRecord = db.tokens.find((t) => 
      (t.email && t.email.toLowerCase() === cleanEmail) ||
      (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === cleanEmail)
    );
  }

  if (tokenRecord) {
    tokenRecord.active = active;
    tokenRecord.updatedAt = Date.now();
    saveDb(db);
  }

  // Update Supabase meli_token and meli_tokens tables
  const { url, key, isConfigured } = getRawSupabaseCredentials();
  if (isConfigured) {
    try {
      const { createClient } = await import('@supabase/supabase-js');
      const supabase = createClient(url, key);
      const tables = ['meli_token', 'meli_tokens'];
      for (const table of tables) {
        try {
          let q = supabase.from(table).update({
            active,
            updated_at: new Date().toISOString(),
          });
          if (meliUserId) {
            q = q.eq('user_id', meliUserId);
          } else if (userEmail) {
            q = q.eq('email', userEmail);
          }
          await q;
        } catch {}
      }
      console.log(`[Supabase] Estado active = ${active} actualizado en meli_token/meli_tokens`);
    } catch (sbErr) {
      console.warn('Error updating active in Supabase meli_token:', sbErr);
    }
  }

  res.json({
    success: true,
    message: active ? 'Notificaciones activadas' : 'Notificaciones desactivadas',
    active,
  });
});

/**
 * Link an authenticated Mercado Libre store to a Supabase user
 */
apiRouter.post('/user/link', async (req: Request, res: Response) => {
  const { meliUserId, supabaseUserId, supabaseUserEmail } = req.body;
  if (!supabaseUserId || !supabaseUserEmail) {
    return res.status(400).json({ error: 'Faltan parámetros de usuario de Supabase' });
  }

  const db = getDb();
  let tokenRecord = null;
  if (meliUserId) {
    tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  }
  // Fallback to latest token if not explicitly given
  if (!tokenRecord && db.tokens.length > 0) {
    tokenRecord = db.tokens[0];
  }

  if (tokenRecord) {
    tokenRecord.supabaseUserId = supabaseUserId;
    tokenRecord.supabaseUserEmail = supabaseUserEmail;
    tokenRecord.updatedAt = Date.now();
    saveDb(db);

    // Also update Supabase table meli_tokens
    const { url, key, isConfigured } = getRawSupabaseCredentials();
    if (isConfigured) {
      try {
        const { createClient } = await import('@supabase/supabase-js');
        const supabase = createClient(url, key);
        await supabase
          .from('meli_tokens')
          .update({
            email: supabaseUserEmail,
            updated_at: new Date().toISOString(),
          })
          .eq('user_id', tokenRecord.userId);
      } catch (sbErr) {
        console.warn('Error updating Supabase link:', sbErr);
      }
    }

    return res.json({ success: true, message: 'Cuenta vinculada exitosamente con Supabase', tokenRecord });
  }

  res.status(404).json({ error: 'No se encontró registro de Mercado Libre para vincular' });
});

/**
 * Disconnect seller store and delete user account permanently
 */
apiRouter.post('/user/disconnect-and-delete', async (req: Request, res: Response) => {
  const { meliUserId, supabaseUserId, userEmail } = req.body;

  try {
    const authUser = await getAuthenticatedUser(req);
    if (authUser) {
      const isAdmin = Boolean(
        (authUser.app_metadata && (authUser.app_metadata.role === 'admin' || authUser.app_metadata.is_admin === true)) ||
        (authUser.user_metadata && (authUser.user_metadata.role === 'admin' || authUser.user_metadata.is_admin === true))
      );
      if (!isAdmin) {
        const isSelf = (supabaseUserId && authUser.id === supabaseUserId) ||
                       (userEmail && authUser.email?.toLowerCase() === String(userEmail).toLowerCase().trim());
        if (!isSelf) {
          return res.status(403).json({ error: 'No tienes autorización para eliminar esta cuenta' });
        }
      }
    }

    const db = getDb();
    const creds = getRawClientCredentials();

    // Find token record to obtain the access token and user ID before deleting
    let tokenRecord = null;
    if (meliUserId) {
      tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
    }
    if (!tokenRecord && userEmail) {
      const cleanEmail = String(userEmail).trim().toLowerCase();
      tokenRecord = db.tokens.find((t) => 
        (t.email && t.email.toLowerCase() === cleanEmail) ||
        (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === cleanEmail)
      );
    }
    if (!tokenRecord && supabaseUserId) {
      tokenRecord = db.tokens.find((t) => t.supabaseUserId === supabaseUserId);
    }

    let accessToken: string | null = null;
    let targetMeliUserId: number | string | null = meliUserId || (tokenRecord?.userId ? tokenRecord.userId : null);

    if (tokenRecord && tokenRecord.encryptedAccessToken) {
      accessToken = decryptData(tokenRecord.encryptedAccessToken);
    }

    // Fallback: Check Supabase meli_tokens table if accessToken is not in local db
    if (!accessToken && targetMeliUserId) {
      const { url, key, isConfigured } = getRawSupabaseCredentials();
      if (isConfigured) {
        try {
          const { createClient } = await import('@supabase/supabase-js');
          const supabase = createClient(url, key);
          const { data } = await supabase
            .from('meli_tokens')
            .select('access_token, user_id')
            .eq('user_id', targetMeliUserId)
            .maybeSingle();
          if (data?.access_token) {
            accessToken = data.access_token;
          }
        } catch (sbErr) {
          console.warn('[Mercado Libre] Could not query meli_tokens for access token:', sbErr);
        }
      }
    }

    // 1. Revoke authorization / permissions in Mercado Libre API
    // DELETE https://api.mercadolibre.com/users/{USER_ID}/applications/{APP_ID}
    if (accessToken && targetMeliUserId && creds.clientId) {
      try {
        console.log(`[Mercado Libre] Revocando permisos en Mercado Libre para usuario ${targetMeliUserId} en aplicación ${creds.clientId}...`);
        const revokeRes = await fetch(
          `https://api.mercadolibre.com/users/${targetMeliUserId}/applications/${creds.clientId}`,
          {
            method: 'DELETE',
            headers: {
              Authorization: `Bearer ${accessToken}`,
            },
          }
        );
        console.log(`[Mercado Libre] Respuesta de revocación de permisos (status: ${revokeRes.status})`);
      } catch (revokeErr) {
        console.warn('[Mercado Libre] Error al revocar permisos en la API de Mercado Libre:', revokeErr);
      }
    }

    // 2. Remove tokens from database store
    if (meliUserId) {
      db.tokens = db.tokens.filter((t) => String(t.userId) !== String(meliUserId));
    }
    if (userEmail) {
      const cleanEmail = String(userEmail).trim().toLowerCase();
      db.tokens = db.tokens.filter((t) => 
        (!t.email || t.email.toLowerCase() !== cleanEmail) &&
        (!t.supabaseUserEmail || t.supabaseUserEmail.toLowerCase() !== cleanEmail)
      );
    }
    if (supabaseUserId) {
      db.tokens = db.tokens.filter((t) => t.supabaseUserId !== supabaseUserId);
    }
    saveDb(db);

    // 3. Remove tokens from Supabase meli_tokens table
    if (targetMeliUserId) {
      await deleteMeliTokensFromSupabase(targetMeliUserId);
    }

    // 4. Delete user account from Supabase Auth
    await deleteSupabaseUser(supabaseUserId, userEmail);

    res.json({
      success: true,
      message: 'Cuenta de Mercado Libre desconectada y usuario eliminado permanentemente.',
    });
  } catch (err: any) {
    console.error('Error disconnecting and deleting user:', err);
    res.status(500).json({
      success: false,
      error: err.message || 'Error al desconectar y eliminar usuario',
    });
  }
});

/**
 * Get Supabase client configuration for browser Auth SDK
 */
apiRouter.get('/supabase/client-config', (_req: Request, res: Response) => {
  const creds = getRawSupabaseCredentials();
  res.json({
    url: creds.url,
    key: creds.key,
    isConfigured: creds.isConfigured,
  });
});

/**
 * Generate OAuth Authorization URL
 */
apiRouter.get('/auth/url', (req: Request, res: Response) => {
  const settings = getAppSettings();
  const creds = getRawClientCredentials();

  if (!creds.clientId) {
    return res.status(400).json({
      error: 'Debe configurar el Client ID (App ID) de Mercado Libre primero.',
    });
  }

  const country = (req.query.country as string) || settings.defaultCountry || 'ar';
  const userEmail = (req.query.userEmail as string || req.query.email as string || '').trim();
  const userId = (req.query.userId as string || '').trim();
  const redirectUri = getCanonicalRedirectUri(req);
  const state = generateRandomToken(16);

  registerOAuthState(state, country, redirectUri, userEmail, userId);

  const scope = (req.query.scope as string) || 'read offline_access';

  const authUrl = buildAuthUrl({
    clientId: creds.clientId,
    redirectUri,
    country,
    state,
    scope,
  });

  res.json({
    url: authUrl,
    state,
    redirectUri,
    country,
    scope,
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
 * Seller Store Endpoints
 */
apiRouter.get('/seller/dashboard', async (req: Request, res: Response) => {
  try {
    const tokenId = (req.query.tokenId as string) || '';
    if (!tokenId) {
      const tokens = getAllTokens(false);
      if (tokens.length === 0) {
        return res.status(404).json({ error: 'No hay cuentas conectadas' });
      }
      const data = await getSellerDashboardData(tokens[0].id);
      return res.json(data);
    }
    const data = await getSellerDashboardData(tokenId);
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

apiRouter.patch('/seller/products/:productId', async (req: Request, res: Response) => {
  try {
    const { productId } = req.params;
    const { tokenId, price, status, available_quantity } = req.body;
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
  try {
    const { questionId } = req.params;
    const { tokenId, answer } = req.body;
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
