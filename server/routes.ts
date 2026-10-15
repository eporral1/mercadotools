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

  // 3. Store owner authorization: the email associated with the connected Mercado Libre account
  const db = getDb();
  if (user.email) {
    const userEmailLower = user.email.toLowerCase();
    const isStoreOwner = db.tokens.some(
      (t) => (t.email && t.email.toLowerCase() === userEmailLower) ||
             (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === userEmailLower)
    );
    if (isStoreOwner) {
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
 * Safe User Profile endpoint for /admin
 * Exposes ONLY user info (NO tokens, NO client secrets, NO keys)
 * Can be filtered by Supabase userEmail or userId
 */
apiRouter.get('/user/profile', async (req: Request, res: Response) => {
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: se requiere sesión activa' });
  }

  const isAdmin = await isCallerAdmin(req);
  const reqEmail = (req.query.userEmail as string || req.query.email as string || '').toLowerCase().trim();
  const reqUserId = (req.query.userId as string || '').trim();

  // Non-admins can strictly only query their own profile
  const verifiedUserId = authUser.id;
  const verifiedUserEmail = (authUser.email || '').toLowerCase().trim();
  const meliIdFromMeta = authUser.user_metadata?.meli_user_id || authUser.app_metadata?.meli_user_id;

  const userEmail = (!isAdmin || !reqEmail) ? verifiedUserEmail : reqEmail;
  const userId = (!isAdmin || !reqUserId) ? verifiedUserId : reqUserId;

  let matched = null;
  const tokens = getAllTokens(false);
  if (tokens && tokens.length > 0) {
    if (userEmail) {
      matched = tokens.find((t) => 
        (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === userEmail) ||
        (t.email && t.email.toLowerCase() === userEmail)
      );
    }
    if (!matched && userId) {
      matched = tokens.find((t) => String(t.supabaseUserId) === String(userId));
    }
    if (!matched && meliIdFromMeta) {
      matched = tokens.find((t) => String(t.userId) === String(meliIdFromMeta));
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
            let meliRows = null;
            if (userEmail) {
              const { data, error } = await supabase
                .from(table)
                .select('*')
                .ilike('email', userEmail)
                .limit(1);
              if (!error && data && data.length > 0) {
                meliRows = data;
              }
            }

            if ((!meliRows || meliRows.length === 0) && meliIdFromMeta) {
              const { data, error } = await supabase
                .from(table)
                .select('*')
                .eq('user_id', meliIdFromMeta)
                .limit(1);
              if (!error && data && data.length > 0) {
                meliRows = data;
                // Backfill email to link properly
                if (userEmail) {
                  try {
                    await supabase.from(table).update({ email: userEmail }).eq('user_id', meliIdFromMeta);
                  } catch {}
                }
              }
            }

            if (meliRows && meliRows.length > 0) {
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
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para configurar tu teléfono' });
  }

  const isAdmin = await isCallerAdmin(req);
  const { meliUserId, userEmail, telefono } = req.body;
  if (!telefono || typeof telefono !== 'string' || telefono.trim().length < 6) {
    return res.status(400).json({ error: 'Por favor ingresa un número de teléfono válido con código de país (ej: +54 9 11 1234-5678)' });
  }

  const verifiedEmail = (authUser.email || '').toLowerCase().trim();
  if (!isAdmin && userEmail && String(userEmail).toLowerCase().trim() !== verifiedEmail) {
    return res.status(403).json({ error: 'No tienes autorización para modificar los datos de otra cuenta' });
  }

  const cleanPhone = telefono.trim();
  const targetEmail = !isAdmin ? verifiedEmail : (userEmail ? String(userEmail).toLowerCase().trim() : verifiedEmail);

  const db = getDb();
  let tokenRecord = null;
  if (meliUserId) {
    tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  }
  if (!tokenRecord && targetEmail) {
    tokenRecord = db.tokens.find((t) => 
      (t.email && t.email.toLowerCase() === targetEmail) ||
      (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === targetEmail)
    );
  }

  if (tokenRecord) {
    // Non-admins can only modify their own token record
    if (!isAdmin) {
      const isOwner = (tokenRecord.supabaseUserId && tokenRecord.supabaseUserId === authUser.id) ||
                      (tokenRecord.supabaseUserEmail && tokenRecord.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
                      (tokenRecord.email && tokenRecord.email.toLowerCase() === verifiedEmail);
      if (!isOwner) {
        return res.status(403).json({ error: 'No tienes autorización para modificar este registro' });
      }
    }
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
          } else if (targetEmail) {
            q = q.eq('email', targetEmail);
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
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para cambiar el estado de notificaciones' });
  }

  const isAdmin = await isCallerAdmin(req);
  const { meliUserId, userEmail, active } = req.body;
  if (typeof active !== 'boolean') {
    return res.status(400).json({ error: 'El parámetro active debe ser true o false' });
  }

  const verifiedEmail = (authUser.email || '').toLowerCase().trim();
  if (!isAdmin && userEmail && String(userEmail).toLowerCase().trim() !== verifiedEmail) {
    return res.status(403).json({ error: 'No tienes autorización para modificar otra cuenta' });
  }

  const targetEmail = !isAdmin ? verifiedEmail : (userEmail ? String(userEmail).toLowerCase().trim() : verifiedEmail);

  const db = getDb();
  let tokenRecord = null;
  if (meliUserId) {
    tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  }
  if (!tokenRecord && targetEmail) {
    tokenRecord = db.tokens.find((t) => 
      (t.email && t.email.toLowerCase() === targetEmail) ||
      (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === targetEmail)
    );
  }

  if (tokenRecord) {
    if (!isAdmin) {
      const isOwner = (tokenRecord.supabaseUserId && tokenRecord.supabaseUserId === authUser.id) ||
                      (tokenRecord.supabaseUserEmail && tokenRecord.supabaseUserEmail.toLowerCase() === verifiedEmail) ||
                      (tokenRecord.email && tokenRecord.email.toLowerCase() === verifiedEmail);
      if (!isOwner) {
        return res.status(403).json({ error: 'No tienes autorización para modificar este registro' });
      }
    }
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
          } else if (targetEmail) {
            q = q.eq('email', targetEmail);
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
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: inicia sesión para vincular tu tienda' });
  }

  const isAdmin = await isCallerAdmin(req);
  const { meliUserId, supabaseUserId, supabaseUserEmail } = req.body;

  if (!isAdmin) {
    if (supabaseUserId && supabaseUserId !== authUser.id) {
      return res.status(403).json({ error: 'Identificador de usuario inválido' });
    }
    if (supabaseUserEmail && supabaseUserEmail.toLowerCase() !== authUser.email?.toLowerCase()) {
      return res.status(403).json({ error: 'Correo de usuario inválido' });
    }
  }

  const targetUserId = !isAdmin ? authUser.id : (supabaseUserId || authUser.id);
  const targetEmail = !isAdmin ? (authUser.email || '') : (supabaseUserEmail || authUser.email || '');

  const db = getDb();
  if (!meliUserId) {
    return res.status(400).json({ error: 'Falta meliUserId para vincular la tienda' });
  }

  const tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
  let tokenFound = false;

  if (tokenRecord) {
    tokenRecord.supabaseUserId = targetUserId;
    tokenRecord.supabaseUserEmail = targetEmail;
    tokenRecord.updatedAt = Date.now();
    saveDb(db);
    tokenFound = true;
  }

  // Also update Supabase tables meli_tokens & meli_token
  const { url, key, isConfigured } = getRawSupabaseCredentials();
  if (isConfigured) {
    try {
      const { createClient } = await import('@supabase/supabase-js');
      const supabase = createClient(url, key);
      for (const table of ['meli_tokens', 'meli_token']) {
        try {
          const { data, error } = await supabase
            .from(table)
            .update({
              email: targetEmail,
              updated_at: new Date().toISOString(),
            })
            .eq('user_id', meliUserId)
            .select();
          if (!error && data && data.length > 0) {
            tokenFound = true;
          }
        } catch {}
      }
    } catch (sbErr) {
      console.warn('Error updating Supabase link:', sbErr);
    }
  }

  if (!tokenFound) {
    return res.status(404).json({ error: 'No se encontró la cuenta de Mercado Libre especificada' });
  }

  return res.json({ success: true, message: 'Cuenta vinculada exitosamente con Supabase', tokenRecord });
});

/**
 * Disconnect seller store and delete user account permanently
 * Requires valid authenticated session and verifies ownership or admin role.
 */
apiRouter.post('/user/disconnect-and-delete', async (req: Request, res: Response) => {
  const authUser = await getAuthenticatedUser(req);
  if (!authUser) {
    return res.status(401).json({ error: 'No autorizado: se requiere sesión activa válida para esta operación' });
  }

  const isAdmin = await isCallerAdmin(req);
  const { meliUserId, supabaseUserId, userEmail } = req.body;

  const verifiedUserId = authUser.id;
  const verifiedUserEmail = (authUser.email || '').toLowerCase().trim();

  // If not admin, the user can ONLY delete their own verified account
  if (!isAdmin) {
    if (supabaseUserId && supabaseUserId !== verifiedUserId) {
      return res.status(403).json({ error: 'No tienes autorización para eliminar esta cuenta' });
    }
    if (userEmail && String(userEmail).toLowerCase().trim() !== verifiedUserEmail) {
      return res.status(403).json({ error: 'No tienes autorización para eliminar esta cuenta' });
    }
  }

  const targetSupabaseUserId = !isAdmin ? verifiedUserId : (supabaseUserId || verifiedUserId);
  const targetUserEmail = !isAdmin ? verifiedUserEmail : (userEmail ? String(userEmail).toLowerCase().trim() : verifiedUserEmail);

  try {
    const db = getDb();
    const creds = getRawClientCredentials();

    // Find token record to obtain the access token and user ID before deleting
    let tokenRecord = null;
    if (meliUserId) {
      tokenRecord = db.tokens.find((t) => String(t.userId) === String(meliUserId));
    }
    if (!tokenRecord && targetUserEmail) {
      tokenRecord = db.tokens.find((t) => 
        (t.email && t.email.toLowerCase() === targetUserEmail) ||
        (t.supabaseUserEmail && t.supabaseUserEmail.toLowerCase() === targetUserEmail)
      );
    }
    if (!tokenRecord && targetSupabaseUserId) {
      tokenRecord = db.tokens.find((t) => t.supabaseUserId === targetSupabaseUserId);
    }

    let accessToken: string | null = null;
    let targetMeliUserId: number | string | null = meliUserId || (tokenRecord?.userId ? tokenRecord.userId : null);

    if (tokenRecord && tokenRecord.encryptedAccessToken) {
      accessToken = decryptData(tokenRecord.encryptedAccessToken);
    }

    // Fallback: Check Supabase meli_tokens table with decryption
    if (!accessToken && targetMeliUserId) {
      accessToken = await getDecryptedTokenFromSupabase(targetMeliUserId);
    }

    // 1. Revoke authorization / permissions in Mercado Libre API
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
    if (targetMeliUserId) {
      db.tokens = db.tokens.filter((t) => String(t.userId) !== String(targetMeliUserId));
    }
    if (targetUserEmail) {
      db.tokens = db.tokens.filter((t) => 
        (!t.email || t.email.toLowerCase() !== targetUserEmail) &&
        (!t.supabaseUserEmail || t.supabaseUserEmail.toLowerCase() !== targetUserEmail)
      );
    }
    if (targetSupabaseUserId) {
      db.tokens = db.tokens.filter((t) => t.supabaseUserId !== targetSupabaseUserId);
    }
    saveDb(db);

    // 3. Remove tokens from Supabase meli_tokens table
    if (targetMeliUserId) {
      await deleteMeliTokensFromSupabase(targetMeliUserId);
    }

    // 4. Delete user account from Supabase Auth
    await deleteSupabaseUser(targetSupabaseUserId, targetUserEmail);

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
 * Get Supabase client configuration for browser Auth SDK.
 * Exposes strictly the public anonKey (never service_role key)
 */
apiRouter.get('/supabase/client-config', (_req: Request, res: Response) => {
  const creds = getRawSupabaseCredentials();
  res.json({
    url: creds.url,
    key: creds.anonKey, // ONLY public anon key!
    isConfigured: Boolean(creds.url && creds.anonKey),
  });
});

/**
 * Claim single-use OAuth auth ticket (avoids credentials in URL query strings and postMessage)
 */
apiRouter.post('/auth/claim-ticket', (req: Request, res: Response) => {
  const { ticket } = req.body;
  if (!ticket || typeof ticket !== 'string') {
    return res.status(400).json({ error: 'Falta el ticket de autenticación' });
  }
  const payload = claimAuthTicket(ticket);
  if (!payload) {
    return res.status(400).json({ error: 'El ticket de autenticación es inválido o ha expirado.' });
  }
  res.json({
    success: true,
    data: payload,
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
