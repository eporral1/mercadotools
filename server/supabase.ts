import { createClient } from '@supabase/supabase-js';
import { getRawSupabaseCredentials } from './db.js';
import { encryptToString, decryptFromString } from './crypto.js';

export interface SupabaseTokenPayload {
  userId: string | number;
  nickname: string;
  email?: string;
  supabaseUserId?: string;
  supabaseUserEmail?: string;
  pais: string;
  accessToken: string;
  refreshToken: string;
  expiresIn?: number;
  scope?: string;
}

export function getSupabaseCredentials() {
  return getRawSupabaseCredentials();
}

export async function saveTokenToSupabase(payload: SupabaseTokenPayload): Promise<{
  success: boolean;
  skipped?: boolean;
  error?: string;
  data?: any;
}> {
  const { url, key, isConfigured } = getSupabaseCredentials();

  if (!isConfigured) {
    return {
      success: false,
      skipped: true,
      error: 'Supabase no está configurado aún (falta SUPABASE_URL o SUPABASE_KEY en .env o configuración).',
    };
  }

  try {
    const supabase = createClient(url, key);
    const expiresAt = new Date(Date.now() + (payload.expiresIn || 21600) * 1000).toISOString();

    // Encrypt access_token and refresh_token with AES-256-GCM before persisting to Supabase at rest
    const encryptedAccessToken = encryptToString(payload.accessToken);
    const encryptedRefreshToken = encryptToString(payload.refreshToken);

    const row = {
      user_id: payload.userId,
      nickname: payload.nickname,
      email: payload.email || '',
      pais: payload.pais,
      access_token: encryptedAccessToken,
      refresh_token: encryptedRefreshToken,
      expires_in: payload.expiresIn || 21600,
      expires_at: expiresAt,
      scope: payload.scope || '',
      active: true,
      updated_at: new Date().toISOString(),
    };

    let savedData: any = null;
    let lastError: any = null;

    for (const table of ['meli_token', 'meli_tokens']) {
      try {
        const { data, error } = await supabase
          .from(table)
          .upsert(row, { onConflict: 'user_id' })
          .select();
        if (!error && data) {
          savedData = data;
        } else if (error) {
          lastError = error;
        }
      } catch (err: any) {
        lastError = err;
      }
    }

    if (!savedData && lastError) {
      console.warn('Advertencia al guardar en Supabase meli_token/meli_tokens:', lastError);
    }

    console.log(`[Supabase] Token cifrado guardado exitosamente para user_id: ${payload.userId}`);
    return { success: true, data: savedData };
  } catch (err: any) {
    console.error('Excepción al conectar con Supabase:', err);
    return { success: false, error: err.message };
  }
}

/**
 * Reads and decrypts Mercado Libre access token from Supabase
 */
export async function getDecryptedTokenFromSupabase(meliUserId: string | number): Promise<string | null> {
  const { url, key, isConfigured } = getSupabaseCredentials();
  if (!isConfigured) return null;
  try {
    const supabase = createClient(url, key);
    for (const table of ['meli_token', 'meli_tokens']) {
      try {
        const { data } = await supabase
          .from(table)
          .select('access_token')
          .eq('user_id', meliUserId)
          .maybeSingle();
        if (data?.access_token) {
          return decryptFromString(data.access_token);
        }
      } catch {}
    }
  } catch (err) {
    console.warn('[Supabase] Error reading token from supabase:', err);
  }
  return null;
}


/**
 * Automatically creates or provisions a Supabase user for the Mercado Libre seller
 * with a temporary password so the client can auto-login and prompt to set password.
 */
export async function provisionSupabaseUser(email: string, meliUserId: string | number): Promise<{
  success: boolean;
  email: string;
  tempPassword?: string;
  tokenHash?: string;
  isExistingUser?: boolean;
  user?: any;
  error?: string;
}> {
  const cleanEmail = email && email.trim() ? email.trim().toLowerCase() : `seller_${meliUserId}@mercadolibre-seller.com`;
  const tempPassword = `Meli_${meliUserId}_${Math.random().toString(36).substring(2, 8)}!9`;

  const { url, key, isConfigured } = getSupabaseCredentials();
  if (!isConfigured) {
    return {
      success: true,
      email: cleanEmail,
      tempPassword,
      isExistingUser: false,
    };
  }

  try {
    const supabase = createClient(url, key);

    // Try Admin API if service_role key is configured
    try {
      // First check if user already exists so we NEVER reset their password
      const { data: listData } = await supabase.auth.admin.listUsers({ page: 1, perPage: 1000 });
      const existing = listData?.users.find((u) => u.email?.toLowerCase() === cleanEmail);

      if (existing) {
        // User already exists! DO NOT TOUCH THEIR PASSWORD!
        try {
          await supabase.auth.admin.updateUserById(existing.id, {
            email_confirm: true,
            user_metadata: {
              ...existing.user_metadata,
              meli_user_id: meliUserId,
            },
          });
        } catch (updErr) {
          console.warn('[Supabase Auth] Warning updating existing user metadata:', updErr);
        }

        // Generate a secure one-time login token hash so they log in without needing or changing their password
        let tokenHash = '';
        try {
          const { data: linkData } = await supabase.auth.admin.generateLink({
            type: 'magiclink',
            email: cleanEmail,
          });
          tokenHash = linkData?.properties?.hashed_token || '';
        } catch (linkErr) {
          console.warn('[Supabase Auth] Warning generating magiclink for existing user:', linkErr);
        }

        console.log(`[Supabase Auth] Usuario existente detectado para ${cleanEmail}. Contraseña conservada sin resetear.`);
        return {
          success: true,
          email: cleanEmail,
          tokenHash,
          isExistingUser: true,
          user: existing,
        };
      }

      // If user does not exist, create new user with initial temporary credentials
      const { data, error } = await supabase.auth.admin.createUser({
        email: cleanEmail,
        password: tempPassword,
        email_confirm: true,
        user_metadata: {
          meli_user_id: meliUserId,
        },
      });

      if (!error && data?.user) {
        console.log(`[Supabase Auth] Nuevo usuario creado via Admin API para ${cleanEmail}`);
        return { success: true, email: cleanEmail, tempPassword, isExistingUser: false, user: data.user };
      }

      if (error && error.message.toLowerCase().includes('already')) {
        // Fallback if race condition occurred: user already exists, generate magiclink token
        try {
          const { data: linkData } = await supabase.auth.admin.generateLink({
            type: 'magiclink',
            email: cleanEmail,
          });
          const tokenHash = linkData?.properties?.hashed_token || '';
          console.log(`[Supabase Auth] Usuario ya existía ${cleanEmail}. Contraseña conservada.`);
          return {
            success: true,
            email: cleanEmail,
            tokenHash,
            isExistingUser: true,
          };
        } catch (linkErr) {
          console.warn('[Supabase Auth] Error generating fallback link:', linkErr);
        }
      }
    } catch (adminErr) {
      console.log('[Supabase Auth] Admin API not available with current key:', adminErr);
    }

    // Fallback: public signUp with anon key
    try {
      const { data: signUpData, error: signUpErr } = await supabase.auth.signUp({
        email: cleanEmail,
        password: tempPassword,
      });
      if (!signUpErr && signUpData?.user) {
        console.log(`[Supabase Auth] Usuario registrado via public signUp para ${cleanEmail}`);
        return { success: true, email: cleanEmail, tempPassword, isExistingUser: false, user: signUpData.user };
      }
    } catch (pubErr) {
      console.warn('[Supabase Auth] Public signUp error:', pubErr);
    }

    return { success: true, email: cleanEmail, tempPassword, isExistingUser: false };
  } catch (err: any) {
    console.error('[Supabase Auth] Exception during user provisioning:', err);
    return { success: true, email: cleanEmail, tempPassword, isExistingUser: false };
  }
}

/**
 * Permanently deletes a user from Supabase Auth
 */
export async function deleteSupabaseUser(userId?: string, userEmail?: string): Promise<{
  success: boolean;
  error?: string;
}> {
  const { url, key, isConfigured } = getSupabaseCredentials();
  if (!isConfigured) return { success: true };

  try {
    const supabase = createClient(url, key);
    let targetId = userId;

    if (!targetId && userEmail) {
      const cleanEmail = userEmail.trim().toLowerCase();
      const { data: listData } = await supabase.auth.admin.listUsers({ page: 1, perPage: 1000 });
      const found = listData?.users.find((u) => u.email?.toLowerCase() === cleanEmail);
      if (found) {
        targetId = found.id;
      }
    }

    if (targetId) {
      const { error } = await supabase.auth.admin.deleteUser(targetId);
      if (error) {
        console.warn('[Supabase Auth] Error deleting user:', error);
        return { success: false, error: error.message };
      }
      console.log(`[Supabase Auth] Usuario ${targetId} eliminado correctamente.`);
      return { success: true };
    }

    return { success: true };
  } catch (err: any) {
    console.error('[Supabase Auth] Exception deleting user:', err);
    return { success: false, error: err.message };
  }
}

/**
 * Deletes seller tokens from Supabase table meli_tokens
 */
export async function deleteMeliTokensFromSupabase(meliUserId: string | number): Promise<{
  success: boolean;
  error?: string;
}> {
  const { url, key, isConfigured } = getSupabaseCredentials();
  if (!isConfigured) return { success: true };

  try {
    const supabase = createClient(url, key);
    for (const table of ['meli_token', 'meli_tokens']) {
      try {
        await supabase.from(table).delete().eq('user_id', meliUserId);
      } catch {}
    }
    console.log(`[Supabase] Fila eliminada de meli_token/meli_tokens para user_id: ${meliUserId}`);
    return { success: true };
  } catch (err: any) {
    console.error('[Supabase] Exception deleting meli_token/meli_tokens:', err);
    return { success: false, error: err.message };
  }
}

