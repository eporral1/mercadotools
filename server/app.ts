import express, { Request, Response } from 'express';
import dotenv from 'dotenv';
import { apiRouter, getCanonicalRedirectUri } from './routes.js';
import { exchangeCodeForTokens, buildAuthUrl } from './meli.js';
import { getRawClientCredentials, registerOAuthState, consumeOAuthState, getDb, saveDb } from './db.js';
import { provisionSupabaseUser } from './supabase.js';
import { generateRandomToken } from './crypto.js';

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
    const redirectUri = getCanonicalRedirectUri(req);
    const state = generateRandomToken(16);
    registerOAuthState(state, country, redirectUri, userEmail, userId);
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
    return res.status(500).send(`Error iniciando autenticación con Mercado Libre: ${err.message || 'Error desconocido'}`);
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

  if (error) {
    console.error('Mercado Libre OAuth returned error:', error, error_description);
    const errMsg = String(error_description || error || 'Error en autorización de Mercado Libre');
    return res.send(`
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
            <p>${errMsg}</p>
            <script>
              if (window.opener) {
                window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: ${JSON.stringify(errMsg)} }, '*');
                setTimeout(() => window.close(), 3000);
              }
            </script>
            <button onclick="window.close()">Cerrar Ventana</button>
          </div>
        </body>
      </html>
    `);
  }

  if (!code) {
    return res.send(`
      <!DOCTYPE html>
      <html>
        <body style="font-family: sans-serif; text-align: center; padding: 40px;">
          <h2>⚠️ Falta código de autorización</h2>
          <p>No se recibió el parámetro <code>code</code> en la URL de callback.</p>
          <script>
            if (window.opener) {
              window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: 'No se recibió code en la URL' }, '*');
            }
          </script>
        </body>
      </html>
    `);
  }

  try {
    const redirectUri = getCanonicalRedirectUri(req);
    const stateRecord = state ? consumeOAuthState(String(state)) : null;
    const exchangeResult = await exchangeCodeForTokens({
      code: code as string,
      redirectUri,
      supabaseUserEmail: stateRecord?.supabaseUserEmail,
      supabaseUserId: stateRecord?.supabaseUserId,
    });

    if (!exchangeResult.success) {
      const errorDetail = exchangeResult.error || 'Error al intercambiar código';
      return res.send(`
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
              <pre>${errorDetail}</pre>
              <script>
                if (window.opener) {
                  window.opener.postMessage({ type: 'MELI_AUTH_ERROR', error: ${JSON.stringify(errorDetail)} }, '*');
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

    // Automatically provision/create user in Supabase
    let autoEmail = meliEmail;
    let autoTempPassword = '';
    let autoTokenHash = '';
    let isExistingUser = false;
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

    // If user already exists: DO NOT reset password, use tokenHash for seamless login
    let adminRedirectUrl = '/admin';
    if (isExistingUser && autoTokenHash) {
      adminRedirectUrl = `/admin?authMeli=1&tokenHash=${encodeURIComponent(autoTokenHash)}&email=${encodeURIComponent(autoEmail)}&userId=${encodeURIComponent(String(meliUserId))}&isExisting=1`;
    } else if (!isExistingUser && autoTempPassword) {
      adminRedirectUrl = `/admin?authMeli=1&email=${encodeURIComponent(autoEmail)}&tempPassword=${encodeURIComponent(autoTempPassword)}&needsPassword=1&userId=${encodeURIComponent(String(meliUserId))}`;
    }

    return res.send(`
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8" />
          <title>Redirigiendo...</title>
        </head>
        <body>
          <script>
            if (window.opener) {
              try {
                window.opener.postMessage({
                  type: 'MELI_AUTH_SUCCESS',
                  userId: ${JSON.stringify(userRecord.userId)},
                  nickname: ${JSON.stringify(userRecord.nickname)},
                  id: ${JSON.stringify(userRecord.id)},
                  email: ${JSON.stringify(autoEmail)},
                  tokenHash: ${JSON.stringify(autoTokenHash)},
                  tempPassword: ${JSON.stringify(isExistingUser ? '' : autoTempPassword)},
                  needsPassword: ${JSON.stringify(!isExistingUser)},
                  isExistingUser: ${JSON.stringify(isExistingUser)}
                }, '*');
              } catch (e) {}
            }
            window.location.href = ${JSON.stringify(adminRedirectUrl)};
          </script>
        </body>
      </html>
    `);
  } catch (err: any) {
    console.error('Unhandled callback error:', err);
    return res.status(500).send(`Error interno en callback: ${err.message}`);
  }
};

app.get([
  '/auth/callback',
  '/auth/callback/',
  '/api/auth/callback',
  '/api/auth/callback/',
], authCallbackHandler);

export default app;
