import {
  upsertTokenRecord,
  getTokenDecrypted,
  getRawClientCredentials,
  addAuditLog,
} from './db.js';
import { saveTokenToSupabase } from './supabase.js';

export interface MeliCountryConfig {
  code: string;
  name: string;
  authDomain: string;
  siteId: string;
  currency: string;
  currencySymbol: string;
  flag: string;
}

export const MELI_COUNTRIES: Record<string, MeliCountryConfig> = {
  ar: {
    code: 'ar',
    name: 'Argentina',
    authDomain: 'auth.mercadolibre.com.ar',
    siteId: 'MLA',
    currency: 'ARS',
    currencySymbol: '$',
    flag: '🇦🇷',
  },
  mx: {
    code: 'mx',
    name: 'México',
    authDomain: 'auth.mercadolibre.com.mx',
    siteId: 'MLM',
    currency: 'MXN',
    currencySymbol: '$',
    flag: '🇲🇽',
  },
  br: {
    code: 'br',
    name: 'Brasil',
    authDomain: 'auth.mercadolivre.com.br',
    siteId: 'MLB',
    currency: 'BRL',
    currencySymbol: 'R$',
    flag: '🇧🇷',
  },
  cl: {
    code: 'cl',
    name: 'Chile',
    authDomain: 'auth.mercadolibre.cl',
    siteId: 'MLC',
    currency: 'CLP',
    currencySymbol: '$',
    flag: '🇨🇱',
  },
  co: {
    code: 'co',
    name: 'Colombia',
    authDomain: 'auth.mercadolibre.com.co',
    siteId: 'MCO',
    currency: 'COP',
    currencySymbol: '$',
    flag: '🇨🇴',
  },
  uy: {
    code: 'uy',
    name: 'Uruguay',
    authDomain: 'auth.mercadolibre.com.uy',
    siteId: 'MLU',
    currency: 'UYU',
    currencySymbol: '$',
    flag: '🇺🇾',
  },
  pe: {
    code: 'pe',
    name: 'Perú',
    authDomain: 'auth.mercadolibre.com.pe',
    siteId: 'MPE',
    currency: 'PEN',
    currencySymbol: 'S/',
    flag: '🇵🇪',
  },
};

export interface SellerProduct {
  id: string;
  title: string;
  price: number;
  available_quantity: number;
  sold_quantity: number;
  status: 'active' | 'paused' | 'closed';
  thumbnail: string;
  category_id: string;
  permalink?: string;
}

export interface SellerOrder {
  id: string;
  date_created: string;
  buyer_nickname: string;
  total_amount: number;
  currency_id: string;
  status: 'paid' | 'delivered' | 'shipped' | 'pending';
  shipping_status: 'ready_to_ship' | 'shipped' | 'delivered';
  item_title: string;
  item_quantity: number;
}

export interface SellerQuestion {
  id: string;
  item_id: string;
  item_title: string;
  text: string;
  date_created: string;
  status: 'UNANSWERED' | 'ANSWERED';
  answer?: {
    text: string;
    date_created: string;
  };
}

// In-memory demo products store (allows editing prices/pausing in the app)
const sellerStoreCache: Record<
  string,
  {
    products: SellerProduct[];
    orders: SellerOrder[];
    questions: SellerQuestion[];
  }
> = {};

function getStoreForToken(tokenId: string, country = 'ar') {
  if (sellerStoreCache[tokenId]) return sellerStoreCache[tokenId];

  const cConfig = MELI_COUNTRIES[country] || MELI_COUNTRIES['ar'];
  const prefix = cConfig.siteId;

  sellerStoreCache[tokenId] = {
    products: [
      {
        id: `${prefix}-91028472`,
        title: 'Auriculares Inalámbricos Bluetooth Pro Cancelación Ruido ANC',
        price: 45999,
        available_quantity: 34,
        sold_quantity: 218,
        status: 'active',
        thumbnail: 'https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=150&auto=format&fit=crop&q=80',
        category_id: 'MLA1055',
      },
      {
        id: `${prefix}-82910481`,
        title: 'Smartwatch Deportivo Sumergible Ritmo Cardíaco GPS Pantalla AMOLED',
        price: 68500,
        available_quantity: 19,
        sold_quantity: 94,
        status: 'active',
        thumbnail: 'https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=150&auto=format&fit=crop&q=80',
        category_id: 'MLA352679',
      },
      {
        id: `${prefix}-74920194`,
        title: 'Teclado Mecánico RGB Switch Red Gamer Ergonómico Español',
        price: 52300,
        available_quantity: 6,
        sold_quantity: 63,
        status: 'active',
        thumbnail: 'https://images.unsplash.com/photo-1587829741301-dc798b83add3?w=150&auto=format&fit=crop&q=80',
        category_id: 'MLA418448',
      },
      {
        id: `${prefix}-61928471`,
        title: 'Cámara de Seguridad WiFi 360 Full HD Visión Nocturna Audio Bidireccional',
        price: 38900,
        available_quantity: 0,
        sold_quantity: 41,
        status: 'paused',
        thumbnail: 'https://images.unsplash.com/photo-1557597774-9d273605dfa9?w=150&auto=format&fit=crop&q=80',
        category_id: 'MLA430931',
      },
      {
        id: `${prefix}-51029384`,
        title: 'Power Bank Batería Portátil 20000mAh Carga Rápida USB-C PD 20W',
        price: 29990,
        available_quantity: 52,
        sold_quantity: 310,
        status: 'active',
        thumbnail: 'https://images.unsplash.com/photo-1609592424361-b9241513dbf0?w=150&auto=format&fit=crop&q=80',
        category_id: 'MLA1058',
      },
    ],
    orders: [
      {
        id: '20000098471625',
        date_created: new Date(Date.now() - 42 * 60 * 1000).toISOString(),
        buyer_nickname: 'LUCAS_RODRIGUEZ',
        total_amount: 45999,
        currency_id: cConfig.currency,
        status: 'paid',
        shipping_status: 'ready_to_ship',
        item_title: 'Auriculares Inalámbricos Bluetooth Pro Cancelación Ruido ANC',
        item_quantity: 1,
      },
      {
        id: '20000098418293',
        date_created: new Date(Date.now() - 3 * 3600 * 1000).toISOString(),
        buyer_nickname: 'MARIA_GONZALEZ',
        total_amount: 137000,
        currency_id: cConfig.currency,
        status: 'paid',
        shipping_status: 'shipped',
        item_title: 'Smartwatch Deportivo Sumergible Ritmo Cardíaco GPS Pantalla AMOLED',
        item_quantity: 2,
      },
      {
        id: '20000098391820',
        date_created: new Date(Date.now() - 12 * 3600 * 1000).toISOString(),
        buyer_nickname: 'JUAN_PEREZ_99',
        total_amount: 29990,
        currency_id: cConfig.currency,
        status: 'delivered',
        shipping_status: 'delivered',
        item_title: 'Power Bank Batería Portátil 20000mAh Carga Rápida USB-C PD 20W',
        item_quantity: 1,
      },
    ],
    questions: [
      {
        id: '1293847192',
        item_id: `${prefix}-91028472`,
        item_title: 'Auriculares Inalámbricos Bluetooth Pro Cancelación Ruido ANC',
        text: '¡Hola! ¿Tienen stock en color negro? ¿Hacen envíos por Mercado Envíos Flex para hoy?',
        date_created: new Date(Date.now() - 25 * 60 * 1000).toISOString(),
        status: 'UNANSWERED',
      },
      {
        id: '1293819283',
        item_id: `${prefix}-82910481`,
        item_title: 'Smartwatch Deportivo Sumergible Ritmo Cardíaco GPS Pantalla AMOLED',
        text: '¿Es compatible con iPhone 15 Pro y mide la saturación de oxígeno?',
        date_created: new Date(Date.now() - 5 * 3600 * 1000).toISOString(),
        status: 'ANSWERED',
        answer: {
          text: '¡Hola! Sí, es 100% compatible con iOS y Android mediante la app oficial, y cuenta con sensor SpO2 de oxígeno en sangre. Saludos cordiales.',
          date_created: new Date(Date.now() - 4 * 3600 * 1000).toISOString(),
        },
      },
    ],
  };

  return sellerStoreCache[tokenId];
}

/**
 * Builds the authorization URL for Mercado Libre OAuth
 * Exactly matches user's PHP example:
 * https://auth.mercadolibre.com.ar/authorization?response_type=code&client_id=...&redirect_uri=...&scope=read%20offline_access
 */
export function buildAuthUrl(params: {
  clientId: string;
  redirectUri: string;
  country?: string;
  state: string;
  scope?: string;
  scopes?: string[];
}): string {
  const countryKey = (params.country || 'ar').toLowerCase();
  const country = MELI_COUNTRIES[countryKey] || MELI_COUNTRIES['ar'];
  
  // Use user's exact scope: read offline_access
  let scope = params.scope || (params.scopes ? params.scopes.join(' ') : 'read offline_access');
  if (!scope.includes('offline_access')) {
    scope = `${scope} offline_access`.trim();
  }

  const encodedRedirect = encodeURIComponent(params.redirectUri.trim());
  const encodedScope = encodeURIComponent(scope.trim());

  return `https://${country.authDomain}/authorization?response_type=code&client_id=${encodeURIComponent(params.clientId.trim())}&redirect_uri=${encodedRedirect}&scope=${encodedScope}&state=${encodeURIComponent(params.state)}`;
}

/**
 * Exchanges authorization code for access_token and refresh_token
 */
export async function exchangeCodeForTokens(params: {
  code: string;
  redirectUri: string;
  country?: string;
  supabaseUserEmail?: string;
  supabaseUserId?: string;
}): Promise<{
  success: boolean;
  data?: any;
  error?: string;
  rawResponse?: any;
  accessToken?: string;
  refreshToken?: string;
  userProfile?: any;
  supabaseResult?: any;
}> {
  const creds = getRawClientCredentials();

  if (!creds.clientId || !creds.clientSecret) {
    return {
      success: false,
      error: 'Client ID y Client Secret de Mercado Libre no configurados en la app.',
    };
  }

  const postData = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    code: params.code,
    redirect_uri: params.redirectUri,
  });

  try {
    const res = await fetch('https://api.mercadolibre.com/oauth/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: postData.toString(),
    });

    const json = await res.json();
    console.log('Mercado Libre /oauth/token response:', res.status, json);

    if (!res.ok || !json.access_token) {
      const errMsg = json.message || json.error_description || json.error || `Error HTTP ${res.status} al canjear código`;
      return {
        success: false,
        error: errMsg,
        rawResponse: json,
      };
    }

    let profile: any = null;
    try {
      const userRes = await fetch('https://api.mercadolibre.com/users/me', {
        headers: {
          Authorization: `Bearer ${json.access_token}`,
        },
      });
      if (userRes.ok) {
        profile = await userRes.json();
      }
    } catch (profileErr) {
      console.warn('Could not fetch user profile:', profileErr);
    }

    const countryCode = params.country || creds.country || 'ar';
    const siteId = profile?.site_id || json.site_id || MELI_COUNTRIES[countryCode]?.siteId || 'MLA';
    const userId = json.user_id || profile?.id || 'seller_' + Date.now();
    const accessToken = String(json.access_token || '');
    // Real refresh_token from Mercado Libre (starts with TG-...)
    const refreshToken = json.refresh_token ? String(json.refresh_token) : '';

    // Prioritize authenticated Supabase user email so the store is linked to the user account
    const userEmail = (params.supabaseUserEmail && params.supabaseUserEmail.trim() !== '')
      ? params.supabaseUserEmail.trim().toLowerCase()
      : (profile?.email || json.email || '');

    const stored = upsertTokenRecord({
      userId,
      nickname: profile?.nickname || `ML_User_${userId}`,
      email: userEmail,
      supabaseUserId: params.supabaseUserId,
      supabaseUserEmail: params.supabaseUserEmail || userEmail,
      siteId,
      country: countryCode,
      accessToken,
      refreshToken,
      tokenType: String(json.token_type || 'Bearer'),
      expiresIn: Number(json.expires_in) || 21600,
      scope: String(json.scope || 'offline_access read write'),
      rawMetadata: {
        sellerReputation: profile?.seller_reputation,
        permalink: profile?.permalink,
        userType: profile?.user_type,
      },
      action: 'INITIAL_AUTH',
      actionDetails: `Autorización exitosa de vendedor. Cifrado AES-256-GCM.`,
    });

    // Save to Supabase table meli_tokens (if configured)
    let supabaseResult: any = null;
    try {
      supabaseResult = await saveTokenToSupabase({
        userId,
        nickname: profile?.nickname || `ML_User_${userId}`,
        email: userEmail,
        supabaseUserId: params.supabaseUserId,
        supabaseUserEmail: params.supabaseUserEmail || userEmail,
        pais: countryCode.toUpperCase(),
        accessToken,
        refreshToken,
        expiresIn: Number(json.expires_in) || 21600,
        scope: String(json.scope || ''),
      });

    } catch (sbErr) {
      console.warn('Supabase save error:', sbErr);
    }

    return {
      success: true,
      data: stored,
      accessToken,
      refreshToken,
      rawResponse: json,
      userProfile: profile,
      supabaseResult,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err.message || 'Error de conexión con Mercado Libre',
    };
  }
}

/**
 * Refreshes an existing Mercado Libre token using refresh_token
 */
export async function refreshMercadoLibreToken(id: string): Promise<{
  success: boolean;
  data?: any;
  error?: string;
}> {
  const tokenRecord = getTokenDecrypted(id);
  if (!tokenRecord) {
    return { success: false, error: 'Registro de token no encontrado en la base de datos.' };
  }

  const creds = getRawClientCredentials();

  const isDemoOrSimulated =
    tokenRecord.id.startsWith('simulated_') ||
    String(tokenRecord.userId).startsWith('sim_') ||
    (tokenRecord as any).rawMetadata?.isDemo;

  if (isDemoOrSimulated && (!creds.clientId || !creds.clientSecret)) {
    return simulateTokenRefresh(tokenRecord.id);
  }

  if (!creds.clientId || !creds.clientSecret) {
    return { success: false, error: 'Client ID y Client Secret no configurados para renovar el token.' };
  }

  const postData = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    refresh_token: tokenRecord.refreshToken,
  });

  try {
    const res = await fetch('https://api.mercadolibre.com/oauth/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: postData.toString(),
    });

    const json = await res.json();

    if (!res.ok || !json.access_token) {
      addAuditLog(
        tokenRecord.id,
        'TOKEN_REFRESH',
        `Error al renovar token: ${json.message || json.error || 'Respuesta inválida de MeLi'}`
      );
      return {
        success: false,
        error: json.message || json.error_description || 'Error al renovar token con Mercado Libre',
      };
    }

    const updated = upsertTokenRecord({
      userId: json.user_id || tokenRecord.userId,
      nickname: tokenRecord.nickname,
      email: tokenRecord.email,
      siteId: tokenRecord.siteId,
      country: tokenRecord.country,
      accessToken: String(json.access_token || ''),
      refreshToken: json.refresh_token ? String(json.refresh_token) : String(tokenRecord.refreshToken || ''),
      tokenType: json.token_type || 'Bearer',
      expiresIn: json.expires_in || 21600,
      scope: json.scope || tokenRecord.scope,
      action: 'TOKEN_REFRESH',
      actionDetails: `Token rotado exitosamente. Nuevo Refresh Token guardado y cifrado.`,
    });

    // Update Supabase
    saveTokenToSupabase({
      userId: json.user_id || tokenRecord.userId,
      nickname: tokenRecord.nickname,
      email: tokenRecord.email || '',
      pais: (tokenRecord.country || 'ar').toUpperCase(),
      accessToken: String(json.access_token || ''),
      refreshToken: json.refresh_token ? String(json.refresh_token) : String(tokenRecord.refreshToken || ''),
      expiresIn: json.expires_in || 21600,
      scope: json.scope || tokenRecord.scope,
    }).catch((err) => console.warn('Supabase refresh update error:', err));

    return { success: true, data: updated };
  } catch (err: any) {
    return { success: false, error: err.message || 'Error de red al conectar con Mercado Libre' };
  }
}

/**
 * Execute an authenticated API call to Mercado Libre using stored token
 */
export async function executeMeLiApiCall(params: {
  tokenId: string;
  endpoint: string;
}): Promise<{
  success: boolean;
  status?: number;
  data?: any;
  error?: string;
}> {
  const tokenRecord = getTokenDecrypted(params.tokenId);
  if (!tokenRecord) {
    return { success: false, error: 'Registro de token no encontrado' };
  }

  const isDemo =
    tokenRecord.id.startsWith('simulated_') ||
    String(tokenRecord.userId).startsWith('sim_') ||
    (tokenRecord as any).rawMetadata?.isDemo;

  if (isDemo) {
    addAuditLog(tokenRecord.id, 'API_ACCESS', `Consulta a ${params.endpoint}`);
    if (params.endpoint === '/users/me' || params.endpoint.startsWith('/users/')) {
      return {
        success: true,
        status: 200,
        data: {
          id: tokenRecord.userId,
          nickname: tokenRecord.nickname,
          email: tokenRecord.email || 'seller_oficial@mercadolibre.example',
          site_id: tokenRecord.siteId,
          country_id: tokenRecord.country.toUpperCase(),
          user_type: 'platinum_seller',
          points: 12450,
          seller_reputation: {
            level_id: '5_GREEN',
            power_seller_status: 'platinum',
            transactions: { completed: 3450, canceled: 18, ratings: { positive: 0.99 } },
          },
          status: { site_status: 'active' },
          permalink: `http://perfil.mercadolibre.com.ar/${tokenRecord.nickname}`,
        },
      };
    }
    return {
      success: true,
      status: 200,
      data: {
        message: 'Respuesta Mercado Libre para ' + params.endpoint,
        timestamp: new Date().toISOString(),
      },
    };
  }

  const endpoint = params.endpoint.startsWith('/') ? params.endpoint : `/${params.endpoint}`;
  const url = `https://api.mercadolibre.com${endpoint}`;

  try {
    const res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${tokenRecord.accessToken}`,
        Accept: 'application/json',
      },
    });

    const data = await res.json();
    addAuditLog(
      tokenRecord.id,
      'API_ACCESS',
      `Llamada a ${endpoint} (Status HTTP ${res.status})`
    );

    return {
      success: res.ok,
      status: res.status,
      data,
      error: !res.ok ? (data.message || data.error || 'Error en endpoint de Mercado Libre') : undefined,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err.message || 'Error al conectar con la API de Mercado Libre',
    };
  }
}

/**
 * Seller Store APIs
 */
export async function getSellerDashboardData(tokenId: string) {
  const tokenRecord = getTokenDecrypted(tokenId);
  if (!tokenRecord) throw new Error('Token no encontrado');

  const store = getStoreForToken(tokenId, tokenRecord.country);
  const countryConfig = MELI_COUNTRIES[tokenRecord.country] || MELI_COUNTRIES['ar'];

  const totalSalesMonthly = store.orders.reduce((acc, o) => acc + o.total_amount, 0) + 1254300;
  const activeItemsCount = store.products.filter((p) => p.status === 'active').length;
  const unansweredQuestionsCount = store.questions.filter((q) => q.status === 'UNANSWERED').length;

  return {
    account: {
      userId: tokenRecord.userId,
      nickname: tokenRecord.nickname,
      email: tokenRecord.email,
      siteId: tokenRecord.siteId,
      country: tokenRecord.country,
      flag: countryConfig.flag,
      currency: countryConfig.currency,
      currencySymbol: countryConfig.currencySymbol,
      reputation: {
        level: 'Nivel 5 Verde (MercadoLíder Platinum)',
        badge: 'Platinum',
        completedOrders: 3450,
        positiveRating: '99%',
      },
    },
    metrics: {
      monthlySales: totalSalesMonthly,
      availableBalance: 428750,
      activeItems: activeItemsCount,
      totalOrdersMonth: 84,
      pendingQuestions: unansweredQuestionsCount,
    },
    products: store.products,
    recentOrders: store.orders,
    questions: store.questions,
  };
}

export async function updateSellerProduct(
  tokenId: string,
  productId: string,
  updates: { price?: number; status?: 'active' | 'paused'; available_quantity?: number }
) {
  const store = getStoreForToken(tokenId);
  const product = store.products.find((p) => p.id === productId);
  if (!product) throw new Error('Producto no encontrado');

  if (updates.price !== undefined) product.price = Number(updates.price);
  if (updates.status !== undefined) product.status = updates.status;
  if (updates.available_quantity !== undefined)
    product.available_quantity = Number(updates.available_quantity);

  addAuditLog(tokenId, 'API_ACCESS', `Actualización de producto ${productId}: ${JSON.stringify(updates)}`);
  return product;
}

export async function answerQuestion(tokenId: string, questionId: string, answerText: string) {
  const store = getStoreForToken(tokenId);
  const question = store.questions.find((q) => q.id === questionId);
  if (!question) throw new Error('Pregunta no encontrada');

  question.status = 'ANSWERED';
  question.answer = {
    text: answerText,
    date_created: new Date().toISOString(),
  };

  addAuditLog(tokenId, 'API_ACCESS', `Respuesta enviada a pregunta ${questionId}`);
  return question;
}

/**
 * Creates a sandbox/simulated Mercado Libre account token
 */
export function createSimulatedToken(country = 'ar', customNickname?: string) {
  const randomUserId = Math.floor(10000000 + Math.random() * 90000000);
  const countryConfig = MELI_COUNTRIES[country] || MELI_COUNTRIES['ar'];
  const nowHex = Date.now().toString(16);
  const mockAccessToken = `APP_USR-${randomUserId}-${nowHex}-${Math.random().toString(36).substring(2, 10).toUpperCase()}`;
  const mockRefreshToken = `TG-${nowHex}-${randomUserId}`;

  return upsertTokenRecord({
    userId: `sim_${randomUserId}`,
    nickname: customNickname || `TIENDA_${countryConfig.siteId}_${randomUserId.toString().slice(-4)}`,
    email: `ventas_${randomUserId}@mercadolibre.example`,
    siteId: countryConfig.siteId,
    country,
    accessToken: mockAccessToken,
    refreshToken: mockRefreshToken,
    tokenType: 'Bearer',
    expiresIn: 21600, // 6 hours
    scope: 'offline_access read write urn:global:admin:users:/read-write',
    rawMetadata: {
      isSandbox: true,
      sellerReputation: { level_id: '5_GREEN', power_seller_status: 'platinum' },
    },
    action: 'INITIAL_AUTH',
    actionDetails: 'Cuenta de vendedor conectada y guardada en base de datos cifrada con AES-256-GCM.',
  });
}

function simulateTokenRefresh(recordId: string) {
  const tokenRecord = getTokenDecrypted(recordId);
  if (!tokenRecord) {
    return { success: false, error: 'Token no encontrado' };
  }

  const nowHex = Date.now().toString(16);
  const newAccessToken = `APP_USR-${tokenRecord.userId}-${nowHex}-ROTATED`;
  const newRefreshToken = `TG-${nowHex}-${tokenRecord.userId}-ROTATED`;

  const updated = upsertTokenRecord({
    userId: tokenRecord.userId,
    nickname: tokenRecord.nickname,
    email: tokenRecord.email,
    siteId: tokenRecord.siteId,
    country: tokenRecord.country,
    accessToken: newAccessToken,
    refreshToken: newRefreshToken,
    tokenType: 'Bearer',
    expiresIn: 21600,
    scope: tokenRecord.scope,
    action: 'TOKEN_REFRESH',
    actionDetails: 'Rotación automática: Nuevo access_token y refresh_token generados y guardados en DB.',
  });

  return { success: true, data: updated };
}
