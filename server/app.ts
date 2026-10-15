import express, { Request, Response } from 'express';
import dotenv from 'dotenv';
import { apiRouter, getCanonicalRedirectUri } from './routes.js';
import { exchangeCodeForTokens, buildAuthUrl } from './meli.js';
import {
  getRawClientCredentials,
  getRawSupabaseCredentials,
  registerOAuthState,
  consumeOAuthState,
  issueAuthTicket,
  getDb,
  saveDb,
} from './db.js';
import { provisionSupabaseUser } from './supabase.js';
import { generateRandomToken, createCompactToken } from './crypto.js';

dotenv.config();

export const app = express();

// Middleware for JSON & URL-encoded bodies
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Normalization middleware for Vercel rewrites:
// When Vercel rewrites /auth/... or /api/... to /api, it may preserve the original path
// in req.headers['x-matched-path'] or req.url.
app.use((req, _res, next) => {
  const matched = req.headers['x-matched-path'];
  if (typeof matched === 'string' && (matched.startsWith('/auth') || matched.startsWith('/api'))) {
    const queryIdx = req.url.indexOf('?');
    const query = queryIdx >= 0 ? req.url.substring(queryIdx) : '';
    req.url = matched + query;
  }
  next();
});

// Mount /api router
app.use('/api', apiRouter);

/**
 * Escapes unsafe characters for HTML interpolation to prevent Reflected XSS
 */
function escapeHtml(str: unknown): string {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Resolves safe exact window origin for postMessage target (never wildcard '*')
 */
function getTargetOrigin(req: Request): string {
  if (process.env.APP_URL && process.env.APP_URL.trim() !== '') {
    try {
      const u = new URL(process.env.APP_URL);
      return u.origin;
    } catch {}
  }
  const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
  const host = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:3000';
  return `${protocol}://${host}`;
}

/**
 * Direct OAuth initiation for Mercado Libre
 * Supports both /auth/mercadolibre and /api/auth/mercadolibre
 */
const authMeliHandler = (req: Request, res: Response) => {
  try {
    const creds = getRawClientCredentials();
    if (!creds.clientId) {
      console.warn('MELI_CLIENT_ID not configured, redirecting to /settings');
      return res.redirect('/settings?error=missing_credentials');
    }
    const country = creds.country || 'ar';
    const userEmail = (req.query.userEmail as string || req.query.email as string || '').trim();
    const userId = (req.query.userId as string || '').trim();
    const clientOrigin = (req.query.origin as string || '').trim() || getTargetOrigin(req);
    const redirectUri = getCanonicalRedirectUri(req);
    const nonce = generateRandomToken(8);
    const state = createCompactToken({
      nonce,
      country,
      redirectUri,
      email: userEmail,
      userId,
      origin: clientOrigin,
    });
    registerOAuthState(state, country, redirectUri, userEmail, userId, clientOrigin);
    const authUrl = buildAuthUrl({
      clientId: creds.clientId,
      redirectUri,
      country,
      state,
      scope: 'read offline_access',
    });
    return res.redirect(authUrl);
  } catch (err: any) {
    console.error('Error in authMeliHandler:', err);
    return res.status(500).send(`Error iniciando autenticación con Mercado Libre: ${escapeHtml(err.message || 'Error desconocido')}`);
  }
};

app.get([
  '/auth/mercadolibre',
  '/auth/mercadolibre/',
  '/api/auth/mercadolibre',
  '/api/auth/mercadolibre/',
], authMeliHandler);

/**
 * OAuth Callback Handler for Mercado Libre
 * Handles /auth/callback and /api/auth/callback
 */
const authCallbackHandler = async (req: Request, res: Response) => {
  const { code, state, error, error_description } = req.query;
  let targetOrigin = getTargetOrigin(req);

  if (error) {
    console.error('Mercado Libre OAuth returned error:', error, error_description);
    const rawErrMsg = String(error_description || error || 'Error en autorización de Mercado Libre');
    const safeErrMsg = escapeHtml(rawErrMsg);
    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8" />
          <title>Error de Autenticación - Mercado Libre</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #fff5f5; color: #333; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
            .card { background: white; padding: 32px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.1); max-width: 450px; text-align: center; border-top: 5px solid #e53e3e; }
            h2 { color: #c53030; margin-top: 0; }
            p { line-height: 1.5; color: #4a5568; }
            button { background: #e53e3e; color: white; border: 0; padding: 10px 20px; border-radius: 6px; font-weight: bold; cursor: pointer; margin-top: 15px; }
          </style>
        </head>
        <body>
          <div class="card">
            <h2>❌ Error de Autorización</h2>
            <p>${safeErrMsg}</p>
            <script>
              if (window.opener) {
                window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: ${JSON.stringify(rawErrMsg)} }, ${JSON.stringify(targetOrigin)});
                setTimeout(() => window.close(), 3000);
              }
            </script>
            <button onclick="window.close()">Cerrar Ventana</button>
          </div>
        </body>
      </html>
    `);
  }

  // 1. Strict state parameter validation (Anti-CSRF & flow integrity)
  if (!state || typeof state !== 'string') {
    console.warn('OAuth callback rejected: missing state parameter');
    const rawMsg = 'Parámetro state ausente en la llamada de retorno. Por seguridad, la solicitud fue rechazada.';
    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
        <body style="font-family: sans-serif; text-align: center; padding: 40px; background: #fff5f5;">
          <h2>❌ Solicitud Rechazada</h2>
          <p>${escapeHtml(rawMsg)}</p>
          <button onclick="window.close()">Cerrar</button>
        </body>
      </html>
    `);
  }

  const stateRecord = consumeOAuthState(state);
  if (!stateRecord) {
    console.warn('OAuth callback rejected: invalid or expired state parameter');
    const rawMsg = 'El parámetro state de seguridad no es válido o ha expirado. Por favor, inicia la vinculación nuevamente.';
    return res.status(403).send(`
      <!DOCTYPE html>
      <html>
        <body style="font-family: sans-serif; text-align: center; padding: 40px; background: #fff5f5;">
          <h2>❌ Estado de Seguridad Inválido</h2>
          <p>${escapeHtml(rawMsg)}</p>
          <button onclick="window.close()">Cerrar</button>
        </body>
      </html>
    `);
  }

  if (stateRecord.clientOrigin) {
    targetOrigin = stateRecord.clientOrigin;
  }

  // 2. Validate authorization code
  if (!code || typeof code !== 'string') {
    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
        <body style="font-family: sans-serif; text-align: center; padding: 40px;">
          <h2>⚠️ Falta código de autorización</h2>
          <p>No se recibió el parámetro <code>code</code> en la URL de callback.</p>
          <script>
            if (window.opener) {
              window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: 'No se recibió code en la URL' }, ${JSON.stringify(targetOrigin)});
            }
          </script>
        </body>
      </html>
    `);
  }

  try {
    const redirectUri = getCanonicalRedirectUri(req);
    const exchangeResult = await exchangeCodeForTokens({
      code: code as string,
      redirectUri,
      supabaseUserEmail: stateRecord.supabaseUserEmail,
      supabaseUserId: stateRecord.supabaseUserId,
    });

    if (!exchangeResult.success) {
      const errorDetail = exchangeResult.error || 'Error al intercambiar código';
      const safeDetail = escapeHtml(errorDetail);
      return res.status(400).send(`
        <!DOCTYPE html>
        <html>
          <head>
            <meta charset="utf-8" />
            <title>Error en Intercambio de Tokens</title>
            <style>
              body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #fff5f5; color: #333; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
              .card { background: white; padding: 32px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.1); max-width: 480px; text-align: center; border-top: 5px solid #e53e3e; }
              h2 { color: #c53030; margin-top: 0; }
              pre { background: #f7fafc; padding: 12px; border-radius: 6px; text-align: left; font-size: 13px; overflow: auto; border: 1px solid #e2e8f0; }
            </style>
          </head>
          <body>
            <div class="card">
              <h2>❌ Fallo al Canjear Tokens</h2>
              <p>Mercado Libre rechazó la solicitud de canje con el servidor:</p>
              <pre>${safeDetail}</pre>
              <script>
                if (window.opener) {
                  window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: ${JSON.stringify(errorDetail)} }, ${JSON.stringify(targetOrigin)});
                }
              </script>
              <p style="font-size: 12px; color: #718096; margin-top: 15px;">Verifica que el Client Secret y la Redirect URI coincidan exactamente con tu aplicación en developers.mercadolibre.com</p>
              <button onclick="window.close()" style="background: #4a5568; color: white; border: 0; padding: 8px 16px; border-radius: 6px; cursor: pointer;">Cerrar</button>
            </div>
          </body>
        </html>
      `);
    }

    const userRecord = exchangeResult.data;
    const meliEmail = userRecord.email || exchangeResult.userProfile?.email || '';
    const meliUserId = userRecord.userId;

    // Check if the OAuth was started by an already authenticated user!
    const existingSupabaseEmail = (stateRecord.supabaseUserEmail || '').toLowerCase().trim();
    const existingSupabaseUserId = stateRecord.supabaseUserId || '';

    let autoEmail = existingSupabaseEmail || meliEmail;
    let autoTempPassword = '';
    let autoTokenHash = '';
    let isExistingUser = Boolean(existingSupabaseEmail);

    if (existingSupabaseEmail) {
      // User is already authenticated! Link this store directly to their account
      userRecord.supabaseUserEmail = existingSupabaseEmail;
      if (existingSupabaseUserId) userRecord.supabaseUserId = existingSupabaseUserId;

      const db = getDb();
      const storedItem = db.tokens.find(t => String(t.userId) === String(meliUserId));
      if (storedItem) {
        storedItem.supabaseUserEmail = existingSupabaseEmail;
        storedItem.email = existingSupabaseEmail;
        if (existingSupabaseUserId) storedItem.supabaseUserId = existingSupabaseUserId;
        saveDb(db);
      }

      // Also ensure Supabase tables meli_token and meli_tokens have this user's email
      const { url, key, isConfigured } = getRawSupabaseCredentials();
      if (isConfigured) {
        try {
          const { createClient } = await import('@supabase/supabase-js');
          const supabase = createClient(url, key);
          for (const tbl of ['meli_token', 'meli_tokens']) {
            try {
              await supabase
                .from(tbl)
                .update({ email: existingSupabaseEmail, updated_at: new Date().toISOString() })
                .eq('user_id', meliUserId);
            } catch {}
          }
          if (existingSupabaseUserId) {
            try {
              await supabase.auth.admin.updateUserById(existingSupabaseUserId, {
                user_metadata: { meli_user_id: meliUserId },
              });
            } catch {}
          }
        } catch (sbLinkErr) {
          console.warn('Error linking in Supabase:', sbLinkErr);
        }
      }
    } else {
      // Only provision a new user if no existing user was logged in
      try {
        const prov = await provisionSupabaseUser(meliEmail, meliUserId);
        autoEmail = prov.email;
        autoTempPassword = prov.tempPassword || '';
        autoTokenHash = prov.tokenHash || '';
        isExistingUser = Boolean(prov.isExistingUser);

        if (prov.user?.id) {
          userRecord.supabaseUserId = prov.user.id;
          userRecord.supabaseUserEmail = autoEmail;
          const db = getDb();
          const storedItem = db.tokens.find(t => String(t.userId) === String(meliUserId));
          if (storedItem) {
            storedItem.supabaseUserId = prov.user.id;
            storedItem.supabaseUserEmail = autoEmail;
            if (!storedItem.email && autoEmail) storedItem.email = autoEmail;
            saveDb(db);
          }
        }
      } catch (provErr) {
        console.warn('Could not auto-provision Supabase user:', provErr);
      }
    }

    // Issue a short-lived, single-use ticket to prevent leaking credentials in URL or postMessage
    const ticket = issueAuthTicket({
      userId: userRecord.userId,
      nickname: userRecord.nickname,
      email: autoEmail,
      tokenHash: autoTokenHash,
      tempPassword: isExistingUser ? '' : autoTempPassword,
      isExistingUser,
    });

    // The redirect URL contains ONLY the opaque single-use ticket (no passwords, no hashes)
    const adminRedirectUrl = `/admin?authMeli=1&ticket=${encodeURIComponent(ticket)}`;

    return res.send(`
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8" />
          <title>Redirigiendo...</title>
        </head>
        <body>
          <script>
            if (window.opener && !window.opener.closed) {
              try {
                window.opener.postMessage({
                  type: 'MELI_AUTH_SUCCESS',
                  ticket: ${JSON.stringify(ticket)},
                  userId: ${JSON.stringify(userRecord.userId)},
                  nickname: ${JSON.stringify(userRecord.nickname)},
                }, ${JSON.stringify(targetOrigin)});
              } catch (e) {}
              setTimeout(function() {
                window.close();
              }, 400);
            } else {
              window.location.href = ${JSON.stringify(adminRedirectUrl)};
            }
          </script>
        </body>
      </html>
    `);

  } catch (err: any) {
    console.error('Unhandled callback error:', err);
    return res.status(500).send(`Error interno en callback: ${escapeHtml(err.message)}`);
  }
};

app.get([
  '/auth/callback',
  '/auth/callback/',
  '/api/auth/callback',
  '/api/auth/callback/',
], authCallbackHandler);

export default app;
