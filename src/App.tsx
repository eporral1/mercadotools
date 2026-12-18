import React, { useState, useEffect, useCallback, useRef } from 'react';
import { createClient, SupabaseClient, User, Session } from '@supabase/supabase-js';
import {
  Copy,
  Check,
  ExternalLink,
  ShieldCheck,
  RefreshCw,
  Lock,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  Eye,
  EyeOff,
  Code2,
  Key,
  Database,
  LogIn,
  LogOut,
  ArrowLeft,
  Mail,
  Shield,
  Settings as SettingsIcon,
  User as UserIcon,
  CheckCircle,
} from 'lucide-react';

interface TokenRecord {
  id: string;
  userId: string | number;
  nickname?: string;
  email?: string;
  siteId?: string;
  country?: string;
  tokenType?: string;
  expiresIn?: number;
  expiresAt?: number;
  secondsRemaining?: number;
  scope?: string;
  status?: string;
  refreshCount?: number;
  decryptedAccessToken?: string;
  decryptedRefreshToken?: string;
  maskedAccessToken?: string;
  maskedRefreshToken?: string;
  createdAt?: number;
  updatedAt?: number;
  encryption?: {
    algorithm: string;
    accessTokenIv: string;
    accessTokenTag: string;
    refreshTokenIv?: string;
    refreshTokenTag?: string;
  };
  rawMetadata?: any;
}

interface SellerProfile {
  connected: boolean;
  user: {
    userId: string | number;
    nickname: string;
    email: string;
    country: string;
    siteId: string;
    status: string;
    telefono?: string | null;
    active?: boolean;
    isReady?: boolean;
    connectedAt: number;
  } | null;
}

export default function App() {
  // Navigation Route state ('home' | 'admin' | 'settings')
  const [currentPath, setCurrentPath] = useState<'home' | 'admin' | 'settings'>(() => {
    const p = window.location.pathname.toLowerCase();
    if (p === '/admin' || p === '/admin/') return 'admin';
    if (p === '/settings' || p === '/settings/') return 'settings';
    return 'home';
  });

  // Supabase Client & Auth State
  const [supabaseConfig, setSupabaseConfig] = useState<{ url: string; key: string; isConfigured: boolean } | null>(null);
  const [supabaseClient, setSupabaseClient] = useState<SupabaseClient | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [authChecking, setAuthChecking] = useState(true);

  // Check if current authenticated user is admin via Supabase (app_metadata.role or user_metadata.role or is_admin flag)
  const isUserAdmin = Boolean(
    user && (
      (user.app_metadata && (user.app_metadata.role === 'admin' || user.app_metadata.is_admin === true)) ||
      (user.user_metadata && (user.user_metadata.role === 'admin' || user.user_metadata.is_admin === true))
    )
  );

  // Seller profile for /admin (Public user info only, NO tokens or secrets)
  const [sellerProfile, setSellerProfile] = useState<SellerProfile | null>(null);
  const [loadingProfile, setLoadingProfile] = useState(false);

  // WhatsApp Phone Number State
  const [phoneInput, setPhoneInput] = useState('');
  const [savingPhone, setSavingPhone] = useState(false);
  const [isEditingPhone, setIsEditingPhone] = useState(false);

  // Supabase Auth Form State
  const [authMode, setAuthMode] = useState<'login' | 'signup' | 'magic'>('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSuccessMsg, setAuthSuccessMsg] = useState<string | null>(null);

  // Auto-login & Permanent password creation state
  const [autoLoggingIn, setAutoLoggingIn] = useState(false);
  const [mustCreatePassword, setMustCreatePassword] = useState(false);
  const [newPasswordInput, setNewPasswordInput] = useState('');
  const [confirmPasswordInput, setConfirmPasswordInput] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordSavedSuccess, setPasswordSavedSuccess] = useState(false);
  const [showChangePasswordModal, setShowChangePasswordModal] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [showConfirmDisconnectModal, setShowConfirmDisconnectModal] = useState(false);

  // Tokens & Settings State (for /settings)
  const [tokens, setTokens] = useState<TokenRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [toast, setToast] = useState<{ message: string; type: 'success' | 'error' | 'info' } | null>(null);

  // Raw JSON expander
  const [expandedTokenId, setExpandedTokenId] = useState<string | null>(null);
  const [revealTokens, setRevealTokens] = useState<Record<string, boolean>>({});

  // Credentials Form State
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [country, setCountry] = useState('ar');
  const [hasSecretConfigured, setHasSecretConfigured] = useState(false);
  const [supabaseUrlInput, setSupabaseUrlInput] = useState('');
  const [supabaseKeyInput, setSupabaseKeyInput] = useState('');
  const [savingConfig, setSavingConfig] = useState(false);
  const [showSqlModal, setShowSqlModal] = useState(false);

  const devCallbackUrl = 'https://ais-dev-w2kljcannn655ojhtmguun-46968805981.us-west1.run.app/auth/callback';
  const prodCallbackUrl = 'https://ais-pre-w2kljcannn655ojhtmguun-46968805981.us-west1.run.app/auth/callback';

  const supabaseSqlScript = `-- 1. Crea la tabla meli_token o meli_tokens en el SQL Editor de Supabase
CREATE TABLE IF NOT EXISTS meli_tokens (
    user_id BIGINT PRIMARY KEY,
    nickname TEXT,
    email TEXT,
    pais TEXT,
    access_token TEXT NOT NULL,
    refresh_token TEXT,
    expires_in INTEGER,
    expires_at TIMESTAMPTZ,
    scope TEXT,
    telefono TEXT,
    active BOOLEAN DEFAULT true,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Si ya tienes la tabla creada, agrega el campo active y telefono:
-- ALTER TABLE meli_tokens ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT true;
-- ALTER TABLE meli_tokens ADD COLUMN IF NOT EXISTS telefono TEXT;

-- 2. Habilita RLS (Row Level Security)
ALTER TABLE meli_tokens ENABLE ROW LEVEL SECURITY;

-- 3. Permite operaciones de backend con la key de Supabase
CREATE POLICY "Permitir operaciones a service_role y anon" ON meli_tokens
    FOR ALL
    USING (true)
    WITH CHECK (true);`;

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  const copyToClipboard = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    showToast('Copiado al portapapeles', 'success');
    setTimeout(() => setCopiedKey(null), 2500);
  };

  // Navigate helper
  const navigateTo = (path: 'home' | 'admin' | 'settings') => {
    setCurrentPath(path);
    const targetUrl = path === 'admin' ? '/admin' : path === 'settings' ? '/settings' : '/';
    window.history.pushState({}, '', targetUrl);
  };

  // Sync with browser back/forward buttons
  useEffect(() => {
    const handlePopState = () => {
      const p = window.location.pathname.toLowerCase();
      if (p === '/admin' || p === '/admin/') setCurrentPath('admin');
      else if (p === '/settings' || p === '/settings/' || p === '/setting' || p === '/setting/') setCurrentPath('settings');
      else setCurrentPath('home');
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  // Keep latest user and session in ref to avoid recreating fetchSellerProfile
  const userRef = useRef<User | null>(null);
  userRef.current = user;

  const sessionRef = useRef<Session | null>(null);
  sessionRef.current = session;

  const profileRequest = useRef(0);
  const [profileError, setProfileError] = useState(false);
  const lastFetchedKey = useRef<string | null>(null);

  // Fetch safe seller profile for /admin (authenticated with Bearer token)
  const [testQuestion, setTestQuestion] = useState('');
  const [testPreview, setTestPreview] = useState('');

  const fetchSellerProfile = useCallback(async (_email?: string, _id?: string) => {
    const current = sessionRef.current;
    if (!current) return;
    const requestId = ++profileRequest.current;
    setLoadingProfile(true);
    setProfileError(false);
    try {
      const query = new URLSearchParams({userEmail: current.user.email || '', userId: current.user.id});
      const res = await fetch('/api/user/profile?' + query, {
        headers: {Authorization: 'Bearer ' + current.access_token},
        cache: 'no-store',
      });
      if (!res.ok) throw new Error('No se pudo consultar el perfil');
      const profile = await res.json();
      if (requestId === profileRequest.current && sessionRef.current?.user.id === current.user.id) {
        setSellerProfile(profile);
      }
    } catch {
      if (requestId === profileRequest.current) setProfileError(true);
    } finally {
      if (requestId === profileRequest.current) setLoadingProfile(false);
    }
  }, []);

  useEffect(() => {
    ++profileRequest.current;
    setSellerProfile(null);
    setProfileError(false);
    if (currentPath === 'admin' && session?.user.id) void fetchSellerProfile();
  }, [currentPath, session?.user.id, fetchSellerProfile]);

  const supabaseInitialized = useRef(false);
  const autoLoginAttempted = useRef(false);

  // Exchanges a short-lived opaque ticket for one-time auth data
  const handleClaimTicket = useCallback(async (ticket: string, activeClient?: any) => {
    const client = activeClient || supabaseClient;
    if (!ticket) return;
    try {
      setAutoLoggingIn(true);
      const res = await fetch('/api/auth/claim-ticket', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket }),
      });
      if (!res.ok) return;
      const json = await res.json();
      const ticketData = json.data;
      if (!ticketData) return;

      if (ticketData.tokenHash && client) {
        const { data: verifyData, error: verifyErr } = await client.auth.verifyOtp({
          token_hash: ticketData.tokenHash,
          type: 'magiclink',
        });
        if (!verifyErr && verifyData?.user) {
          sessionRef.current = verifyData.session;
          setSession(verifyData.session);
          setUser(verifyData.user);
          setMustCreatePassword(false);
          showToast('¡Bienvenido de vuelta! Sesión iniciada.', 'success');
          fetchSellerProfile(verifyData.user.email, verifyData.user.id);
        }
      } else if (ticketData.email && ticketData.tempPassword && client) {
        const { data: signInData, error: signInErr } = await client.auth.signInWithPassword({
          email: ticketData.email,
          password: ticketData.tempPassword,
        });
        if (!signInErr && signInData?.user) {
          sessionRef.current = signInData.session;
          setSession(signInData.session);
          setUser(signInData.user);
          setMustCreatePassword(!ticketData.isExistingUser);
          showToast('¡Cuenta de Mercado Libre conectada y usuario autenticado!', 'success');
          fetchSellerProfile(signInData.user.email, signInData.user.id);
        }
      } else {
        navigateTo('admin');
        const activeEmail = ticketData.email || userRef.current?.email;
        const activeId = userRef.current?.id;
        fetchSellerProfile(activeEmail, activeId);
      }
    } catch (err) {
      console.error('Error claiming auth ticket:', err);
    } finally {
      setAutoLoggingIn(false);
    }
  }, [supabaseClient, fetchSellerProfile]);

  // Fetch Supabase client config and initialize SDK ONCE
  const initSupabaseClient = useCallback(async () => {
    if (supabaseInitialized.current) return;
    supabaseInitialized.current = true;

    try {
      setAuthChecking(true);
      const res = await fetch('/api/supabase/client-config');
      if (res.ok) {
        const conf = await res.json();
        setSupabaseConfig(conf);
        if (conf.isConfigured && conf.url && conf.key) {
          const client = createClient(conf.url, conf.key);
          setSupabaseClient(client);

          // Check current active session first
          const { data: sessionData } = await client.auth.getSession();
          if (sessionData?.session) {
            setSession(sessionData.session);
            setUser(sessionData.session.user);
            sessionRef.current = sessionData.session;
            userRef.current = sessionData.session.user;
          }

          // Check if redirected from /auth/callback with single-use ticket
          const urlParams = new URLSearchParams(window.location.search);
          const ticketParam = urlParams.get('ticket');

          if (ticketParam && !autoLoginAttempted.current) {
            autoLoginAttempted.current = true;
            window.history.replaceState({}, '', '/admin');
            await handleClaimTicket(ticketParam, client);
          } else if (sessionData?.session?.user) {
            fetchSellerProfile(sessionData.session.user.email, sessionData.session.user.id);
          }

          // Subscribe to auth state updates without trigger loop
          const { data: authListener } = client.auth.onAuthStateChange((_event, currentSession) => {
            sessionRef.current = currentSession;
            setSession(currentSession);
            const newUser = currentSession?.user ?? null;
            setUser((prev) => {
              if (prev?.id === newUser?.id && prev?.email === newUser?.email) {
                return prev;
              }
              return newUser;
            });
          });

          return () => {
            authListener.subscription.unsubscribe();
          };
        }
      }
    } catch (err) {
      console.error('Error initializing Supabase Auth:', err);
    } finally {
      setAuthChecking(false);
    }
  }, [handleClaimTicket, fetchSellerProfile]);


  useEffect(() => {
    initSupabaseClient();
  }, [initSupabaseClient]);

  // Load app data
  const loadData = useCallback(async () => {
    try {
      const headers: Record<string, string> = {};
      if (session?.access_token) {
        headers['Authorization'] = `Bearer ${session.access_token}`;
      }
      const [tokRes, confRes] = await Promise.all([
        fetch('/api/tokens?decrypted=true', { headers }),
        fetch('/api/config', { headers }),
      ]);

      if (tokRes.ok) {
        const d = await tokRes.json();
        setTokens(d.tokens || []);
      }

      if (confRes.ok) {
        const c = await confRes.json();
        if (c.clientId) setClientId(c.clientId);
        setHasSecretConfigured(Boolean(c.hasClientSecret));
        if (c.defaultCountry) setCountry(c.defaultCountry);
        if (c.supabaseUrl) setSupabaseUrlInput(c.supabaseUrl);
      }
    } catch (err) {
      console.error('Error fetching data:', err);
    }
  }, [session?.access_token]);

  useEffect(() => {
    if (currentPath === 'settings' && isUserAdmin) {
      loadData();
      const interval = setInterval(loadData, 15000);
      return () => clearInterval(interval);
    }
  }, [loadData, currentPath, isUserAdmin]);

  // Listen for callback message
  useEffect(() => {
    const handleMessage = async (e: MessageEvent) => {
      // Point 5 fix: STRICT ORIGIN VALIDATION
      if (e.origin !== window.location.origin) {
        return;
      }

      if (e.data?.type === 'MELI_AUTH_SUCCESS') {
        showToast('¡Autenticación con Mercado Libre completada!', 'success');
        loadData();
        if (userRef.current?.email) {
          await fetchSellerProfile(userRef.current.email, userRef.current.id);
        } else if (e.data.ticket) {
          await handleClaimTicket(e.data.ticket);
        } else {
          navigateTo('admin');
          await fetchSellerProfile();
        }
      } else if (e.data?.type === 'MELI_AUTH_ERROR') {
        showToast(`Error al autorizar: ${e.data.error}`, 'error');
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [loadData, fetchSellerProfile, handleClaimTicket]);


  // Save Mercado Libre & Supabase Credentials
  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!clientId.trim()) {
      showToast('Ingresa el Client ID de Mercado Libre', 'error');
      return;
    }
    try {
      setSavingConfig(true);
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (session?.access_token) {
        headers['Authorization'] = `Bearer ${session.access_token}`;
      }
      const res = await fetch('/api/config', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          clientId: clientId.trim(),
          clientSecret: clientSecret.trim() || undefined,
          defaultCountry: country,
          supabaseUrl: supabaseUrlInput.trim() || undefined,
          supabaseKey: supabaseKeyInput.trim() || undefined,
        }),
      });
      if (!res.ok) throw new Error('Error al guardar credenciales');
      showToast('Credenciales guardadas y cifradas correctamente', 'success');
      setClientSecret('');
      setSupabaseKeyInput('');
      await loadData();
      await initSupabaseClient();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setSavingConfig(false);
    }
  };

  // Launch OAuth authorization directly with Mercado Libre
  const handleStartAuth = () => {
    try {
      setLoading(true);
      const originParam = `&origin=${encodeURIComponent(window.location.origin)}`;
      const userEmailParam = user?.email
        ? `?userEmail=${encodeURIComponent(user.email)}&userId=${encodeURIComponent(user.id)}${originParam}`
        : `?origin=${encodeURIComponent(window.location.origin)}`;
      const authUrl = `/auth/mercadolibre${userEmailParam}`;
      const width = 600;
      const height = 750;
      const left = window.screenX + (window.outerWidth - width) / 2;
      const top = window.screenY + (window.outerHeight - height) / 2;
      const win = window.open(authUrl, 'meli_oauth_window', `width=${width},height=${height},left=${left},top=${top},status=yes,toolbar=no,menubar=no`);
      if (!win) {
        window.location.href = authUrl;
      }
    } catch (err: any) {
      console.error('Error starting auth:', err);
      const originParam = `&origin=${encodeURIComponent(window.location.origin)}`;
      const userEmailParam = user?.email
        ? `?userEmail=${encodeURIComponent(user.email)}&userId=${encodeURIComponent(user.id)}${originParam}`
        : `?origin=${encodeURIComponent(window.location.origin)}`;
      window.location.href = `/auth/mercadolibre${userEmailParam}`;
    } finally {
      setTimeout(() => setLoading(false), 2000);
    }
  };


  // Refresh token
  const handleRefreshToken = async (id: string) => {
    try {
      setRefreshingId(id);
      const res = await fetch(`/api/tokens/${id}/refresh`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error al renovar token');
      showToast('Token renovado exitosamente con Mercado Libre.', 'success');
      loadData();
      fetchSellerProfile();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setRefreshingId(null);
    }
  };

  // Delete single token
  const handleDeleteToken = async (id: string) => {
    if (!confirm('¿Deseas eliminar este registro de la base de datos?')) return;
    try {
      const res = await fetch(`/api/tokens/${id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Error al eliminar');
      showToast('Registro eliminado de la base de datos', 'info');
      loadData();
      fetchSellerProfile();
    } catch (err: any) {
      showToast(err.message, 'error');
    }
  };

  // Clear all tokens
  const handleClearAll = async () => {
    if (!confirm('¿Eliminar todos los tokens guardados en la base de datos?')) return;
    try {
      const headers: Record<string, string> = {};
      if (session?.access_token) {
        headers['Authorization'] = `Bearer ${session.access_token}`;
      }
      const res = await fetch('/api/tokens', { method: 'DELETE', headers });
      if (!res.ok) throw new Error('Error al vaciar');
      showToast('Base de datos vaciada', 'info');
      loadData();
      fetchSellerProfile();
    } catch (err: any) {
      showToast(err.message, 'error');
    }
  };

  const toggleReveal = (id: string) => {
    setRevealTokens((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  // Supabase Auth Handlers
  const handleSupabaseSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!supabaseClient) {
      setAuthError('Supabase no está configurado en el servidor.');
      return;
    }
    try {
      setAuthLoading(true);
      setAuthError(null);
      setAuthSuccessMsg(null);

      if (authMode === 'login') {
        const { data, error: err } = await supabaseClient.auth.signInWithPassword({
          email: authEmail.trim(),
          password: authPassword,
        });
        if (err) throw err;
        showToast('¡Sesión iniciada con éxito!', 'success');
        if (data.user) {
          if (sellerProfile?.user?.userId) {
            try {
              const linkHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
              if (data.session?.access_token || session?.access_token) {
                linkHeaders['Authorization'] = `Bearer ${data.session?.access_token || session?.access_token}`;
              }
              await fetch('/api/user/link', {
                method: 'POST',
                headers: linkHeaders,
                body: JSON.stringify({
                  meliUserId: sellerProfile.user.userId,
                  supabaseUserId: data.user.id,
                  supabaseUserEmail: data.user.email,
                }),
              });
            } catch (linkErr) {
              console.warn('Error linking user:', linkErr);
            }
          }
          fetchSellerProfile(data.user.email, data.user.id);
        }
      } else if (authMode === 'signup') {
        const { data, error: err } = await supabaseClient.auth.signUp({
          email: authEmail.trim(),
          password: authPassword,
        });
        if (err) throw err;
        setAuthSuccessMsg('Cuenta creada exitosamente.');
        showToast('Cuenta creada con éxito en Supabase.', 'success');
        if (data.user) {
          if (sellerProfile?.user?.userId) {
            try {
              const linkHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
              if (data.session?.access_token || session?.access_token) {
                linkHeaders['Authorization'] = `Bearer ${data.session?.access_token || session?.access_token}`;
              }
              await fetch('/api/user/link', {
                method: 'POST',
                headers: linkHeaders,
                body: JSON.stringify({
                  meliUserId: sellerProfile.user.userId,
                  supabaseUserId: data.user.id,
                  supabaseUserEmail: data.user.email,
                }),
              });
            } catch (linkErr) {
              console.warn('Error linking user:', linkErr);
            }
          }
          fetchSellerProfile(data.user.email, data.user.id);
        }

      } else if (authMode === 'magic') {
        const { error: err } = await supabaseClient.auth.signInWithOtp({
          email: authEmail.trim(),
        });
        if (err) throw err;
        setAuthSuccessMsg('¡Enlace mágico enviado a tu correo! Revisa tu bandeja de entrada.');
        showToast('Enlace mágico enviado por correo.', 'success');
      }
    } catch (err: any) {
      setAuthError(err.message || 'Error al autenticar con Supabase');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSupabaseSignOut = async () => {
    if (!supabaseClient) return;
    try {
      await supabaseClient.auth.signOut();
      sessionRef.current = null;
      ++profileRequest.current;
      setSellerProfile(null);
      setSession(null);
      setUser(null);
      setMustCreatePassword(false);
      setPasswordSavedSuccess(false);
      showToast('Sesión cerrada con Supabase.', 'info');
    } catch (err: any) {
      showToast(err.message, 'error');
    }
  };

  const handleSetPermanentPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPasswordInput.trim()) {
      showToast('Ingresa una contraseña', 'error');
      return;
    }
    if (newPasswordInput.length < 6) {
      showToast('La contraseña debe tener al menos 6 caracteres', 'error');
      return;
    }
    if (newPasswordInput !== confirmPasswordInput) {
      showToast('Las contraseñas no coinciden', 'error');
      return;
    }
    try {
      setSavingPassword(true);
      if (!supabaseClient) throw new Error('Cliente Supabase no inicializado');
      const { data, error } = await supabaseClient.auth.updateUser({
        password: newPasswordInput.trim(),
        data: {
          has_custom_password: true,
        },
      });
      if (error) throw error;
      if (data?.user) {
        setUser(data.user);
      }
      showToast('¡Contraseña guardada con éxito! Ya puedes iniciar sesión con ella.', 'success');
      setMustCreatePassword(false);
      setPasswordSavedSuccess(true);
      setNewPasswordInput('');
      setConfirmPasswordInput('');
      setShowChangePasswordModal(false);
    } catch (err: any) {
      showToast(err.message || 'Error al guardar la contraseña', 'error');
    } finally {
      setSavingPassword(false);
    }
  };

  useEffect(() => {
    if (sellerProfile?.user?.telefono) {
      setPhoneInput(sellerProfile.user.telefono);
    }
  }, [sellerProfile?.user?.telefono]);

  const handleSavePhone = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!phoneInput.trim() || phoneInput.trim().length < 6) {
      showToast('Ingresa un número de WhatsApp válido (ej: +54 9 11 1234-5678)', 'error');
      return;
    }
    try {
      setSavingPhone(true);
      const phoneHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
      if (session?.access_token) {
        phoneHeaders['Authorization'] = `Bearer ${session.access_token}`;
      }
      const res = await fetch('/api/user/phone', {
        method: 'POST',
        headers: phoneHeaders,
        body: JSON.stringify({
          meliUserId: sellerProfile?.user?.userId,
          userEmail: user?.email,
          telefono: phoneInput.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error al guardar el teléfono');
      showToast('¡Número de WhatsApp guardado! Tu cuenta ya está lista para recibir notificaciones.', 'success');
      setIsEditingPhone(false);
      if (sellerProfile?.user) {
        setSellerProfile({
          ...sellerProfile,
          user: {
            ...sellerProfile.user,
            telefono: data.telefono,
            active: data.active !== undefined ? data.active : true,
            isReady: true,
          },
        });
      }
      fetchSellerProfile();
    } catch (err: any) {
      showToast(err.message || 'Error al guardar el teléfono', 'error');
    } finally {
      setSavingPhone(false);
    }
  };

  const [updatingActive, setUpdatingActive] = useState(false);

  const handleToggleActive = async (newActiveState: boolean) => {
    if (!sellerProfile?.user?.telefono && newActiveState) {
      showToast('Configura primero tu número de WhatsApp para activar las notificaciones', 'info');
      setIsEditingPhone(true);
      return;
    }
    try {
      setUpdatingActive(true);
      const activeHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
      if (session?.access_token) {
        activeHeaders['Authorization'] = `Bearer ${session.access_token}`;
      }
      const res = await fetch('/api/user/active', {
        method: 'POST',
        headers: activeHeaders,
        body: JSON.stringify({
          meliUserId: sellerProfile?.user?.userId,
          userEmail: user?.email,
          active: newActiveState,
        }),
      });

      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error al cambiar el estado de notificaciones');

      if (sellerProfile?.user) {
        setSellerProfile({
          ...sellerProfile,
          user: {
            ...sellerProfile.user,
            active: data.active,
          },
        });
      }
      showToast(
        newActiveState
          ? '🔔 Notificaciones activadas: recibirás los mensajes de compradores en WhatsApp.'
          : '🔕 Notificaciones pausadas: no se enviarán mensajes a tu WhatsApp hasta que las vuelvas a activar.',
        newActiveState ? 'success' : 'info'
      );
    } catch (err: any) {
      showToast(err.message || 'Error al cambiar estado de notificaciones', 'error');
    } finally {
      setUpdatingActive(false);
    }
  };

  const handleDisconnectAndDelete = async () => {
    try {
      setDisconnecting(true);
      const meliUserId = sellerProfile?.user?.userId;
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (session?.access_token) {
        headers['Authorization'] = `Bearer ${session.access_token}`;
      }
      const res = await fetch('/api/user/disconnect-and-delete', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          meliUserId,
          supabaseUserId: user?.id,
          userEmail: user?.email,
        }),
      });

      if (!res.ok) {
        const data = await res.json();
        throw new Error(data.error || 'Error al desconectar y eliminar usuario');
      }

      // Sign out from Supabase client
      if (supabaseClient) {
        try {
          await supabaseClient.auth.signOut();
        } catch (e) {
          console.warn('Sign out error:', e);
        }
      }

      sessionRef.current = null;
      ++profileRequest.current;
      setSellerProfile(null);
      setSession(null);
      setUser(null);
      setSellerProfile(null);
      setShowConfirmDisconnectModal(false);
      showToast('Cuenta desconectada y usuario eliminado exitosamente.', 'success');
      navigateTo('home');
    } catch (err: any) {
      showToast(err.message || 'Error al desconectar', 'error');
    } finally {
      setDisconnecting(false);
    }
  };

  // Shared CSS for Home & Admin views
  const sharedHomeStyles = `
    .home-theme {
      --ink: #172b3d;
      --muted: #637487;
      --green: #16a765;
      --green-dark: #0d8b53;
      --yellow: #ffe600;
      --line: #e5ebef;
      --paper: #ffffff;
      --wash: #f5f8fa;
      margin: 0;
      background: var(--paper);
      color: var(--ink);
      font-family: "Segoe UI", Arial, sans-serif;
      -webkit-font-smoothing: antialiased;
      min-height: 100vh;
    }

    .home-theme * { box-sizing: border-box; }
    .home-theme a { color: inherit; text-decoration: none; }

    .home-theme .wrap {
      width: min(1080px, calc(100% - 40px));
      margin-inline: auto;
    }

    .home-theme header {
      height: 76px;
      display: flex;
      align-items: center;
      border-bottom: 1px solid var(--line);
    }

    .home-theme .nav {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
    }

    .home-theme .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-size: 19px;
      font-weight: 750;
      letter-spacing: -.6px;
      cursor: pointer;
    }

    .home-theme .brand-mark {
      width: 38px;
      height: 28px;
      border-radius: 50%;
      background: var(--yellow);
      border: 1px solid #e2d000;
      display: grid;
      place-items: center;
      font-size: 17px;
    }

    .home-theme .brand span span { color: var(--green); }

    .home-theme .nav-cta, .home-theme .primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      background: var(--yellow);
      color: #243746;
      border: 1px solid #e5d200;
      border-radius: 9px;
      font-weight: 750;
      transition: background .18s ease, transform .18s ease;
      cursor: pointer;
    }

    .home-theme .nav-cta { padding: 12px 18px; font-size: 14px; }
    .home-theme .primary { padding: 16px 23px; font-size: 16px; }
    .home-theme .nav-cta:hover, .home-theme .primary:hover { background: #f1d900; transform: translateY(-1px); }
    .home-theme .ml-logo { width: 24px; height: 24px; flex: 0 0 auto; }

    .home-theme .hero {
      padding: 78px 0 84px;
      background:
        radial-gradient(ellipse at 78% 45%, #e5f7ee 0, #e5f7ee 20%, transparent 20.5%),
        linear-gradient(180deg, #fff 0%, #fbfdfd 100%);
    }

    .home-theme .hero-grid {
      display: grid;
      grid-template-columns: 1.02fr .98fr;
      align-items: center;
      gap: 64px;
    }

    .home-theme .eyebrow {
      display: inline-block;
      margin-bottom: 20px;
      padding: 7px 11px;
      border-radius: 5px;
      background: #e8f7ef;
      color: var(--green-dark);
      text-transform: uppercase;
      letter-spacing: 1px;
      font-size: 11px;
      font-weight: 800;
    }

    .home-theme h1 {
      max-width: 520px;
      margin: 0 0 18px;
      font-size: clamp(38px, 5vw, 58px);
      line-height: 1.04;
      letter-spacing: -2.6px;
      font-weight: 760;
    }

    .home-theme h1 em { color: var(--green); font-style: normal; }

    .home-theme .intro {
      max-width: 445px;
      margin: 0 0 27px;
      color: var(--muted);
      font-size: 18px;
      line-height: 1.6;
    }

    .home-theme .secure {
      margin-top: 14px;
      color: #7a8997;
      font-size: 12px;
    }

    .home-theme .visual {
      min-height: 355px;
      display: flex;
      align-items: center;
      justify-content: center;
      position: relative;
    }

    .home-theme .question {
      z-index: 2;
      width: 218px;
      position: absolute;
      left: 0;
      top: 48px;
      padding: 0 16px 17px;
      border: 1px solid #e8edf0;
      border-radius: 13px;
      background: white;
      box-shadow: 0 18px 42px #193b4b12;
      transform: rotate(-4deg);
    }

    .home-theme .question-head {
      margin: 0 -16px 15px;
      padding: 13px 16px;
      border-radius: 12px 12px 0 0;
      background: var(--yellow);
      color: #263545;
      font-size: 13px;
      font-weight: 800;
    }

    .home-theme .question small { color: var(--muted); font-size: 11px; }
    .home-theme .question p { margin: 7px 0 0; font-size: 14px; line-height: 1.45; }

    .home-theme .arrow {
      position: absolute;
      z-index: 3;
      left: 43%;
      top: 43%;
      color: var(--green);
      font-size: 38px;
      font-weight: 400;
    }

    .home-theme .phone {
      z-index: 1;
      width: 245px;
      padding: 9px;
      margin-left: 120px;
      border: 3px solid #263b49;
      border-radius: 34px;
      background: #172b37;
      box-shadow: 0 22px 45px #1d38452b;
      transform: rotate(2deg);
    }

    .home-theme .screen {
      min-height: 350px;
      overflow: hidden;
      border-radius: 25px;
      background: #f5f1e8;
    }

    .home-theme .status {
      height: 24px;
      padding: 5px 13px;
      color: white;
      background: #075e54;
      font-size: 10px;
      font-weight: 700;
    }

    .home-theme .chat-head {
      display: flex;
      align-items: center;
      gap: 9px;
      padding: 12px;
      background: #087d6c;
      color: white;
    }

    .home-theme .avatar {
      width: 30px;
      height: 30px;
      display: grid;
      place-items: center;
      border-radius: 50%;
      background: var(--yellow);
      color: #273849;
      font-size: 15px;
    }

    .home-theme .chat-head strong { display: block; font-size: 13px; }
    .home-theme .chat-head small { display: block; margin-top: 2px; font-size: 10px; opacity: .8; }

    .home-theme .chat-body {
      min-height: 250px;
      padding: 18px 10px;
      background-color: #f5f1e8;
      background-image: radial-gradient(#d6d0c4 0.6px, transparent .6px);
      background-size: 13px 13px;
    }

    .home-theme .bubble {
      max-width: 91%;
      margin-bottom: 12px;
      padding: 11px 12px;
      border-radius: 11px;
      background: white;
      box-shadow: 0 1px 1px #0000000b;
      color: #263744;
      font-size: 12px;
      line-height: 1.5;
    }

    .home-theme .bubble.sent { margin-left: auto; background: #d8f8ce; }
    .home-theme .bubble small { display: block; margin-top: 5px; color: #728477; text-align: right; font-size: 9px; }

    .home-theme .chat-input {
      margin: 0 9px 10px;
      padding: 11px;
      border-radius: 20px;
      background: white;
      color: #87939a;
      font-size: 10px;
    }

    .home-theme footer {
      padding: 23px 0;
      border-top: 1px solid var(--line);
      color: #7b8995;
      font-size: 12px;
    }

    .home-theme .footer-inner { display: flex; justify-content: space-between; align-items: center; gap: 15px; }
    .home-theme .footer-inner strong { color: var(--ink); }

    .home-theme .how {
      padding: 54px 0 58px;
      background: var(--wash);
      border-top: 1px solid var(--line);
    }

    .home-theme .how h2 {
      margin: 0 0 10px;
      text-align: center;
      font-size: clamp(25px, 3vw, 32px);
      letter-spacing: -1px;
    }

    .home-theme .how-intro {
      margin: 0 auto 30px;
      max-width: 470px;
      text-align: center;
      color: var(--muted);
      line-height: 1.6;
      font-size: 15px;
    }

    .home-theme .steps {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 18px;
    }

    .home-theme .step {
      padding: 23px 22px;
      background: white;
      border: 1px solid var(--line);
      border-radius: 12px;
    }

    .home-theme .step-number {
      width: 34px;
      height: 34px;
      margin-bottom: 17px;
      display: grid;
      place-items: center;
      border-radius: 9px;
      background: #e6f7ee;
      color: var(--green-dark);
      font-weight: 800;
    }

    .home-theme .step h3 { margin: 0 0 8px; font-size: 16px; }
    .home-theme .step p { margin: 0; color: var(--muted); font-size: 14px; line-height: 1.6; }

    @media (max-width: 760px) {
      .home-theme header { height: 66px; }
      .home-theme .wrap { width: min(100% - 32px, 540px); }
      .home-theme .brand { font-size: 16px; }
      .home-theme .brand-mark { width: 33px; height: 25px; font-size: 15px; }
      .home-theme .nav-cta { padding: 10px 12px; font-size: 12px; }
      .home-theme .hero { padding: 55px 0 50px; background: linear-gradient(180deg, white, #f4fbf7); }
      .home-theme .hero-grid { grid-template-columns: 1fr; gap: 35px; }
      .home-theme .steps { grid-template-columns: 1fr; gap: 12px; }
      .home-theme .how { padding: 42px 0; }
      .home-theme .step { padding: 19px; }
      .home-theme h1 { max-width: 540px; font-size: clamp(39px, 10vw, 54px); letter-spacing: -1.9px; }
      .home-theme .intro { font-size: 16px; }
      .home-theme .visual { min-height: 330px; max-width: 420px; width: 100%; margin: 0 auto; }
      .home-theme .question { left: 1%; top: 43px; width: 190px; }
      .home-theme .question p { font-size: 12px; }
      .home-theme .arrow { left: 41%; top: 42%; font-size: 31px; }
      .home-theme .phone { width: 218px; margin-left: 95px; }
      .home-theme .screen { min-height: 320px; }
      .home-theme .chat-body { min-height: 220px; }
      .home-theme .footer-inner { align-items: flex-start; flex-direction: column; }
    }

    @media (max-width: 390px) {
      .home-theme .nav-cta { padding: 9px 10px; }
      .home-theme .visual { transform: scale(.92); transform-origin: top center; margin-bottom: -20px; }
    }
  `;

  // =========================================================================
  // VIEW 1: HOME (/)
  // =========================================================================
  if (currentPath === 'home') {
    return (
      <div className="home-theme">
        <style>{sharedHomeStyles}</style>

        <header>
          <div className="wrap nav">
            <a className="brand" href="/" aria-label="ML a WhatsApp, inicio">
              <span className="brand-mark" aria-hidden="true">🤝</span>
              <span>ML <span>→</span> WhatsApp</span>
            </a>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              {user ? (
                <>
                  <a
                    href="/admin"
                    onClick={(e) => { e.preventDefault(); navigateTo('admin'); }}
                    className="nav-cta"
                    style={{ background: '#fff', border: '1px solid #cbd5e1', padding: '10px 16px' }}
                  >
                    Mi Panel (/admin)
                  </a>
                  {isUserAdmin && (
                    <a
                      href="/settings"
                      onClick={(e) => { e.preventDefault(); navigateTo('settings'); }}
                      className="nav-cta"
                      style={{ background: '#f1f5f9', border: '1px solid #cbd5e1', padding: '10px 14px', fontSize: '13px' }}
                    >
                      ⚙️ Configuración
                    </a>
                  )}
                </>
              ) : (
                <a
                  href="/admin"
                  onClick={(e) => { e.preventDefault(); navigateTo('admin'); }}
                  className="nav-cta"
                  style={{ background: '#fff', border: '1px solid #cbd5e1', padding: '10px 16px' }}
                >
                  Iniciar Sesión
                </a>
              )}

              <a
                className="nav-cta"
                href={`/auth/mercadolibre${user?.email ? `?userEmail=${encodeURIComponent(user.email)}&userId=${encodeURIComponent(user.id)}` : ''}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                <svg className="ml-logo" viewBox="0 0 48 48" aria-hidden="true">
                  <ellipse cx="24" cy="24" rx="22" ry="18" fill="#ffe600" stroke="#263746" strokeWidth="1.8"/>
                  <path d="M8 23c4-7 10-9 16-5l4 3 4-3c5-3 9-1 11 3l-8 10c-2 2-5 2-7 0l-4-3-4 3c-2 2-5 1-7-1z" fill="#fff" stroke="#263746" strokeWidth="2" strokeLinejoin="round"/>
                  <path d="m17 21 6 4m8-4-5 5m-9-1 5 4m13-4-5 4" stroke="#263746" strokeWidth="1.7" strokeLinecap="round"/>
                </svg>
                {loading ? 'Conectando...' : 'Empezar ahora'}
              </a>
            </div>
          </div>
        </header>

        <main>
          <section className="hero" id="conectar">
            <div className="wrap hero-grid">
              <div>
                <span className="eyebrow">Simple y automático</span>
                <h1>Las preguntas de Mercado Libre, <em>directo a WhatsApp.</em></h1>
                <p className="intro">Recibí las consultas de tus compradores en WhatsApp sin tener que entrar a Mercado Libre todo el tiempo.</p>
                <a
                  className="primary"
                  href={`/auth/mercadolibre${user?.email ? `?userEmail=${encodeURIComponent(user.email)}&userId=${encodeURIComponent(user.id)}` : ''}`}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <svg className="ml-logo" viewBox="0 0 48 48" aria-hidden="true">
                    <ellipse cx="24" cy="24" rx="22" ry="18" fill="#ffe600" stroke="#263746" strokeWidth="1.8"/>
                    <path d="M8 23c4-7 10-9 16-5l4 3 4-3c5-3 9-1 11 3l-8 10c-2 2-5 2-7 0l-4-3-4 3c-2 2-5 1-7-1z" fill="#fff" stroke="#263746" strokeWidth="2" strokeLinejoin="round"/>
                    <path d="m17 21 6 4m8-4-5 5m-9-1 5 4m13-4-5 4" stroke="#263746" strokeWidth="1.7" strokeLinecap="round"/>
                  </svg>
                  {loading ? 'Conectando con Mercado Libre...' : 'Empezar ahora con Mercado Libre'}
                </a>
                <p className="secure">Sin revisar Mercado Libre a cada rato. Sin complicaciones.</p>
              </div>

              <div className="visual" aria-label="Ejemplo de una pregunta de Mercado Libre recibida en WhatsApp">
                <div className="question">
                  <div className="question-head">🟡 Mercado Libre</div>
                  <small>Pregunta del comprador</small>
                  <p>Hola, ¿tenés stock de este producto?</p>
                </div>
                <div className="arrow" aria-hidden="true">⟶</div>
                <div className="phone">
                  <div className="screen">
                    <div className="status">9:41 ▴ ▪︎ ▰</div>
                    <div className="chat-head">
                      <div className="avatar">🤝</div>
                      <div><strong>Mis ventas</strong><small>WhatsApp</small></div>
                    </div>
                    <div className="chat-body">
                      <div className="bubble">Hola, ¿tenés stock de este producto?<small>10:24</small></div>
                      <div className="bubble sent">¡Hola! Sí, tenemos stock. ¿Te ayudo con algo más?<small>10:25 ✓✓</small></div>
                    </div>
                    <div className="chat-input">Escribe un mensaje…</div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <section className="how" aria-labelledby="how-title">
            <div className="wrap">
              <h2 id="how-title">Así de simple</h2>
              <p className="how-intro">Configurás tu cuenta una sola vez y las preguntas empiezan a llegar a WhatsApp.</p>
              <div className="steps">
                <article className="step">
                  <div className="step-number">1</div>
                  <h3>Conectá Mercado Libre</h3>
                  <p>Autorizá el acceso de forma segura desde tu cuenta de vendedor.</p>
                </article>
                <article className="step">
                  <div className="step-number">2</div>
                  <h3>Elegí dónde recibirlas</h3>
                  <p>Configurá el número de WhatsApp que va a recibir las consultas.</p>
                </article>
                <article className="step">
                  <div className="step-number">3</div>
                  <h3>Listo, llegan solas</h3>
                  <p>Cuando un comprador haga una pregunta, recibís el aviso en WhatsApp.</p>
                </article>
              </div>
            </div>
          </section>
        </main>

        <footer>
          <div className="wrap footer-inner">
            <div>
              <strong>ML → WhatsApp</strong>
              <span style={{ marginLeft: '12px' }}>Las preguntas de tus compradores, donde las necesitás.</span>
            </div>
            {isUserAdmin && (
              <a
                href="/settings"
                onClick={(e) => { e.preventDefault(); navigateTo('settings'); }}
                style={{ color: '#94a3b8', fontSize: '11px', textDecoration: 'underline' }}
              >
                Configuración (/settings)
              </a>
            )}
          </div>
        </footer>
      </div>
    );
  }

  // =========================================================================
  // VIEW 2: ADMIN (/admin) - SUPABASE AUTHENTICATED SELLER PANEL
  // =========================================================================
  if (currentPath === 'admin') {
    // If auto-logging in via Mercado Libre callback credentials
    if (autoLoggingIn) {
      return (
        <div className="home-theme">
          <style>{sharedHomeStyles}</style>
          <header>
            <div className="wrap nav">
              <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
                <span className="brand-mark" aria-hidden="true">🤝</span>
                <span>ML <span>→</span> WhatsApp</span>
              </a>
            </div>
          </header>
          <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', padding: '80px 0', display: 'flex', alignItems: 'center' }}>
            <div className="wrap" style={{ width: '100%' }}>
              <div style={{ maxWidth: '480px', margin: '0 auto', background: '#fff', border: '1px solid #e5ebef', borderRadius: '16px', padding: '48px 36px', textAlign: 'center', boxShadow: '0 10px 30px rgba(25, 59, 75, 0.05)' }}>
                <div style={{ width: '48px', height: '48px', border: '4px solid #f1f5f9', borderTopColor: '#ffe600', borderRadius: '50%', margin: '0 auto 20px', animation: 'spin 1s linear infinite' }} />
                <h3 style={{ margin: '0 0 8px', fontSize: '19px', fontWeight: 800, color: '#172b3d' }}>
                  Autenticando con Mercado Libre...
                </h3>
                <p style={{ margin: 0, fontSize: '13px', color: '#637487', lineHeight: 1.5 }}>
                  Iniciando tu sesión de vendedor y preparando tu panel.
                </p>
              </div>
            </div>
          </main>
        </div>
      );
    }

    // While checking Supabase auth status on /admin
    if (authChecking) {
      return (
        <div className="home-theme">
          <style>{sharedHomeStyles}</style>
          <header>
            <div className="wrap nav">
              <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
                <span className="brand-mark" aria-hidden="true">🤝</span>
                <span>ML <span>→</span> WhatsApp</span>
              </a>
            </div>
          </header>
          <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '60px 0' }}>
            <div style={{ width: '40px', height: '40px', border: '3px solid #f1f5f9', borderTopColor: '#ffe600', borderRadius: '50%', margin: '0 auto', animation: 'spin 1s linear infinite' }} />
          </main>
        </div>
      );
    }

    // If not authenticated in Supabase -> Clean Access Screen
    if (!user) {
      return (
        <div className="home-theme">
          <style>{sharedHomeStyles}</style>

          <header>
            <div className="wrap nav">
              <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
                <span className="brand-mark" aria-hidden="true">🤝</span>
                <span>ML <span>→</span> WhatsApp</span>
              </a>

              <a
                href="/"
                onClick={(e) => { e.preventDefault(); navigateTo('home'); }}
                className="nav-cta"
                style={{ padding: '8px 14px', fontSize: '13px' }}
              >
                Volver a Inicio
              </a>
            </div>
          </header>

          <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', padding: '50px 0 80px' }}>
            <div className="wrap">
              <div style={{ maxWidth: '460px', margin: '0 auto', background: '#fff', border: '1px solid #e5ebef', borderRadius: '16px', padding: '36px', boxShadow: '0 10px 30px rgba(25, 59, 75, 0.05)' }}>
                <div style={{ textAlign: 'center', marginBottom: '24px' }}>
                  <span className="eyebrow">Acceso de Vendedor</span>
                  <h2 style={{ fontSize: '22px', fontWeight: 800, margin: '8px 0', color: '#172b3d' }}>
                    Panel de Mercado Libre
                  </h2>
                  <p style={{ color: '#637487', fontSize: '13px', margin: 0 }}>
                    Conecta tu tienda de Mercado Libre para recibir preguntas en WhatsApp o ingresa con tu contraseña.
                  </p>
                </div>

                {/* Primary Button: Connect with Mercado Libre directly */}
                <a
                  href="/auth/mercadolibre"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="primary"
                  style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '12px 20px', fontSize: '14px', textDecoration: 'none', boxSizing: 'border-box' }}
                >
                  <svg className="ml-logo" viewBox="0 0 48 48" aria-hidden="true" style={{ width: '22px', height: '22px' }}>
                    <ellipse cx="24" cy="24" rx="22" ry="18" fill="#ffe600" stroke="#263746" strokeWidth="1.8"/>
                    <path d="M8 23c4-7 10-9 16-5l4 3 4-3c5-3 9-1 11 3l-8 10c-2 2-5 2-7 0l-4-3-4 3c-2 2-5 1-7-1z" fill="#fff" stroke="#263746" strokeWidth="2" strokeLinejoin="round"/>
                    <path d="m17 21 6 4m8-4-5 5m-9-1 5 4m13-4-5 4" stroke="#263746" strokeWidth="1.7" strokeLinecap="round"/>
                  </svg>
                  {loading ? 'Conectando...' : 'Iniciar con Mercado Libre'}
                </a>

                <div style={{ display: 'flex', alignItems: 'center', margin: '24px 0', gap: '10px' }}>
                  <div style={{ flex: 1, height: '1px', background: '#e2e8f0' }} />
                  <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 600 }}>o inicia sesión con tu contraseña</span>
                  <div style={{ flex: 1, height: '1px', background: '#e2e8f0' }} />
                </div>

                {authError && (
                  <div style={{ background: '#fee2e2', border: '1px solid #fca5a5', padding: '10px 14px', borderRadius: '8px', color: '#991b1b', fontSize: '13px', marginBottom: '16px' }}>
                    {authError}
                  </div>
                )}
                {authSuccessMsg && (
                  <div style={{ background: '#dcfce7', border: '1px solid #86efac', padding: '10px 14px', borderRadius: '8px', color: '#166534', fontSize: '13px', marginBottom: '16px' }}>
                    {authSuccessMsg}
                  </div>
                )}

                <form onSubmit={handleSupabaseSignIn} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                      Correo Electrónico
                    </label>
                    <input
                      type="email"
                      required
                      placeholder="tu-correo@ejemplo.com"
                      value={authEmail}
                      onChange={(e) => setAuthEmail(e.target.value)}
                      style={{ width: '100%', padding: '10px 14px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '14px', boxSizing: 'border-box' }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                      Contraseña
                    </label>
                    <input
                      type="password"
                      required
                      placeholder="••••••••"
                      value={authPassword}
                      onChange={(e) => setAuthPassword(e.target.value)}
                      style={{ width: '100%', padding: '10px 14px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '14px', boxSizing: 'border-box' }}
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={authLoading}
                    style={{ width: '100%', padding: '11px', background: '#1e293b', color: '#fff', border: 'none', borderRadius: '8px', fontSize: '13px', fontWeight: 700, cursor: 'pointer', marginTop: '4px' }}
                  >
                    {authLoading ? 'Iniciando sesión...' : 'Iniciar Sesión'}
                  </button>
                </form>
              </div>
            </div>
          </main>

          <footer>
            <div className="wrap footer-inner">
              <div>
                <strong>ML → WhatsApp</strong>
                <span style={{ marginLeft: '12px' }}>Las preguntas de tus compradores, donde las necesitás.</span>
              </div>
            </div>
          </footer>
        </div>
      );
    }

    // Authenticated Seller Panel
    const userProfile = sellerProfile?.user;
    const isConnected = sellerProfile?.connected && Boolean(userProfile);
    const checkingProfile = loadingProfile || (!sellerProfile && !profileError);
    const needsPasswordPrompt = mustCreatePassword || (user && !user.user_metadata?.has_custom_password && !passwordSavedSuccess) || showChangePasswordModal;

    return (
      <div className="home-theme">
        <style>{sharedHomeStyles}</style>

        <header>
          <div className="wrap nav">
            <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
              <span className="brand-mark" aria-hidden="true">🤝</span>
              <span>ML <span>→</span> WhatsApp</span>
            </a>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', background: '#f1f5f9', padding: '6px 12px', borderRadius: '6px', color: '#1e293b' }}>
                <UserIcon style={{ width: '14px', height: '14px' }} />
                <span style={{ fontWeight: 600 }}>{user.email}</span>
              </div>
              {isUserAdmin && (
                <a
                  href="/settings"
                  onClick={(e) => { e.preventDefault(); navigateTo('settings'); }}
                  className="nav-cta"
                  style={{ padding: '6px 12px', fontSize: '12px', background: '#f8fafc', border: '1px solid #cbd5e1' }}
                >
                  ⚙️ Configuración (/settings)
                </a>
              )}
              <button
                onClick={handleSupabaseSignOut}
                style={{ background: '#fff', border: '1px solid #cbd5e1', color: '#475569', padding: '6px 12px', borderRadius: '6px', fontSize: '12px', fontWeight: 600, cursor: 'pointer' }}
              >
                Cerrar sesión
              </button>
            </div>
          </div>
        </header>

        <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', padding: '50px 0 80px' }}>
          <div className="wrap">
            <div style={{ maxWidth: '680px', margin: '0 auto' }}>
              <div style={{ marginBottom: '25px', textAlign: 'center' }}>
                <span className="eyebrow">Panel de Vendedor</span>
                <h1 style={{ fontSize: 'clamp(28px, 4vw, 38px)', margin: '0 auto 12px', textAlign: 'center' }}>
                  {checkingProfile ? <>Consultando tu cuenta de Mercado Libre…</> : profileError ? <>No pudimos consultar tu cuenta</> : isConnected ? (
                    <>Tu cuenta de Mercado Libre está <em>conectada</em></>
                  ) : (
                    <>Vincula tu cuenta de <em>Mercado Libre</em></>
                  )}
                </h1>
                <p style={{ color: '#637487', fontSize: '16px', margin: 0 }}>
                  Las preguntas de tus compradores ahora se redirigen automáticamente a WhatsApp.
                </p>
              </div>

              {/* INDICATION: REQUIRED PERMANENT PASSWORD CREATION */}
              {needsPasswordPrompt && (
                <div style={{ background: '#fffbeb', border: '2px solid #fcd34d', borderRadius: '16px', padding: '24px', marginBottom: '24px', boxShadow: '0 4px 15px rgba(245, 158, 11, 0.08)' }}>
                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px' }}>
                    <div style={{ width: '42px', height: '42px', borderRadius: '10px', background: '#fef3c7', display: 'grid', placeItems: 'center', fontSize: '22px', flexShrink: 0 }}>
                      🔑
                    </div>
                    <div style={{ flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                        <h3 style={{ margin: 0, fontSize: '17px', fontWeight: 800, color: '#92400e' }}>
                          {passwordSavedSuccess ? 'Actualizar contraseña' : '⚠️ Debes crear tu contraseña permanente'}
                        </h3>
                        <span style={{ fontSize: '11px', fontWeight: 700, background: '#fef3c7', color: '#b45309', padding: '3px 8px', borderRadius: '6px' }}>
                          {passwordSavedSuccess ? 'Modificar' : 'Paso Requerido'}
                        </span>
                      </div>
                      <p style={{ margin: '6px 0 16px', fontSize: '13px', color: '#78350f', lineHeight: 1.5 }}>
                        Has ingresado automáticamente tras la autorización con Mercado Libre. Para acceder directamente a tu panel en el futuro con tu correo (<strong>{user.email}</strong>), por favor define una contraseña.
                      </p>

                      <form onSubmit={handleSetPermanentPassword} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px', alignItems: 'end' }}>
                        <div>
                          <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#92400e', marginBottom: '4px' }}>
                            Nueva Contraseña
                          </label>
                          <input
                            type="password"
                            value={newPasswordInput}
                            onChange={(e) => setNewPasswordInput(e.target.value)}
                            placeholder="Mínimo 6 caracteres"
                            required
                            style={{ width: '100%', padding: '10px 12px', borderRadius: '8px', border: '1px solid #fcd34d', fontSize: '13px', background: '#fff', boxSizing: 'border-box' }}
                          />
                        </div>
                        <div>
                          <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#92400e', marginBottom: '4px' }}>
                            Confirmar Contraseña
                          </label>
                          <input
                            type="password"
                            value={confirmPasswordInput}
                            onChange={(e) => setConfirmPasswordInput(e.target.value)}
                            placeholder="Repite la contraseña"
                            required
                            style={{ width: '100%', padding: '10px 12px', borderRadius: '8px', border: '1px solid #fcd34d', fontSize: '13px', background: '#fff', boxSizing: 'border-box' }}
                          />
                        </div>
                        <div>
                          <button
                            type="submit"
                            disabled={savingPassword}
                            style={{ width: '100%', padding: '11px 16px', background: '#b45309', color: '#fff', border: 'none', borderRadius: '8px', fontSize: '13px', fontWeight: 700, cursor: 'pointer', transition: 'background 0.2s', boxSizing: 'border-box' }}
                          >
                            {savingPassword ? 'Guardando...' : '✓ Guardar mi contraseña'}
                          </button>
                        </div>
                      </form>
                    </div>
                  </div>
                </div>
              )}

              {/* Password Configured Notice with Change Option */}
              {(!mustCreatePassword && (user.user_metadata?.has_custom_password || passwordSavedSuccess) && !showChangePasswordModal) && (
                <div style={{ background: '#f0fdf4', border: '1px solid #bbf7d0', borderRadius: '12px', padding: '10px 16px', marginBottom: '20px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', color: '#166534', fontWeight: 600 }}>
                    <span>✅</span>
                    <span>Contraseña permanente activa para <strong>{user.email}</strong></span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowChangePasswordModal(true)}
                    style={{ background: 'none', border: 'none', color: '#15803d', fontSize: '12px', fontWeight: 700, cursor: 'pointer', textDecoration: 'underline' }}
                  >
                    Cambiar contraseña
                  </button>
                </div>
              )}

              {profileError ? (
                <div role="alert" style={{background:"#fff",padding:24,borderRadius:16,textAlign:"center"}}>
                  No pudimos consultar tu cuenta. <button className="primary" onClick={() => void fetchSellerProfile()}>Reintentar</button>
                </div>
              ) : checkingProfile ? (
                <div style={{ background: '#fff', border: '1px solid #e5ebef', borderRadius: '16px', padding: '40px', textAlign: 'center', color: '#637487' }}>
                  Cargando información de tu cuenta vinculada...
                </div>
              ) : isConnected && userProfile ? (
                <div style={{ background: '#fff', border: '1px solid #e5ebef', borderRadius: '16px', padding: '36px', boxShadow: '0 10px 30px rgba(25, 59, 75, 0.05)' }}>
                  <section style={{marginBottom: 24, padding: 16, border: '1px solid #cbd5e1', borderRadius: 12}}>
                    <h3 style={{marginTop: 0}}>Pregunta de prueba</h3>
                    <form onSubmit={event => {
                      event.preventDefault();
                      if (testQuestion.trim()) setTestPreview(testQuestion.trim());
                    }}>
                      <input value={testQuestion} maxLength={1000} required
                        onChange={event => {setTestQuestion(event.target.value); setTestPreview('');}}
                        placeholder="¿Tenés stock en color negro?"
                        aria-label="Texto de la pregunta de prueba"
                        style={{padding: 10, width: '100%', border: '1px solid #cbd5e1', borderRadius: 8}} />
                      <button className="primary" type="submit" style={{marginTop: 10}}>Simular pregunta</button>
                    </form>
                    {testPreview && <div role="status" style={{marginTop: 12, whiteSpace: 'pre-wrap'}}>
                      Vista previa del aviso{'\n'}🤔 PREGUNTA ML{'\n'}{testPreview}
                      <p style={{fontSize: 12}}>Simulación local. No se publicó ni se envió por WhatsApp.</p>
                    </div>}
                  </section>
                  {/* User Profile Header */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '16px', paddingBottom: '24px', borderBottom: '1px solid #e5ebef' }}>
                    <div style={{ width: '56px', height: '56px', borderRadius: '50%', background: '#ffe600', border: '2px solid #e2d000', display: 'grid', placeItems: 'center', fontSize: '24px', fontWeight: 800, color: '#243746' }}>
                      {userProfile.nickname ? userProfile.nickname.charAt(0).toUpperCase() : 'ML'}
                    </div>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <h2 style={{ margin: 0, fontSize: '20px', color: '#172b3d', fontWeight: 800 }}>
                          {userProfile.nickname}
                        </h2>
                        <span style={{ fontSize: '11px', fontWeight: 700, color: '#0d8b53', background: '#e6f7ee', padding: '3px 8px', borderRadius: '5px' }}>
                          Vendedor Verificado
                        </span>
                      </div>
                      <p style={{ margin: '4px 0 0', color: '#637487', fontSize: '13px' }}>
                        Mercado Libre {userProfile.siteId === 'MLA' ? 'Argentina' : userProfile.siteId}
                      </p>
                    </div>
                  </div>

                  {/* Clean User Info Grid (NO tokens, NO secrets) */}
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '20px', padding: '24px 0' }}>
                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        Usuario / Nickname
                      </span>
                      <strong style={{ fontSize: '16px', color: '#172b3d' }}>
                        {userProfile.nickname}
                      </strong>
                    </div>

                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        Correo Electrónico
                      </span>
                      <strong style={{ fontSize: '15px', color: '#172b3d', wordBreak: 'break-all' }}>
                        {userProfile.email || user.email}
                      </strong>
                    </div>

                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        ID de Usuario (Mercado Libre)
                      </span>
                      <strong style={{ fontSize: '16px', color: '#172b3d' }}>
                        {userProfile.userId}
                      </strong>
                    </div>

                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        País de Operación
                      </span>
                      <strong style={{ fontSize: '16px', color: '#172b3d' }}>
                        {userProfile.country.toUpperCase()} ({userProfile.siteId})
                      </strong>
                    </div>

                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        Teléfono WhatsApp
                      </span>
                      <strong style={{ fontSize: '15px', color: userProfile.telefono ? '#172b3d' : '#dc2626' }}>
                        {userProfile.telefono || '⚠️ No configurado'}
                      </strong>
                    </div>

                    <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '10px', border: '1px solid #eef2f6' }}>
                      <span style={{ fontSize: '11px', textTransform: 'uppercase', color: '#637487', fontWeight: 700, letterSpacing: '0.5px', display: 'block', marginBottom: '4px' }}>
                        Estado Notificaciones
                      </span>
                      <strong style={{ fontSize: '15px', color: !userProfile.telefono ? '#dc2626' : (userProfile.active !== false ? '#15803d' : '#b45309') }}>
                        {!userProfile.telefono ? '⚠️ Pendiente teléfono' : (userProfile.active !== false ? '🟢 Activas' : '⏸️ Desactivadas')}
                      </strong>
                    </div>
                  </div>

                  {/* WhatsApp Phone Setup Form / Active Status Banner */}
                  {(!userProfile.telefono || isEditingPhone) ? (
                    <div style={{ background: '#fffbeb', border: '2px solid #fcd34d', borderRadius: '14px', padding: '24px', marginTop: '16px', boxShadow: '0 4px 15px rgba(245, 158, 11, 0.08)' }}>
                      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px', marginBottom: '16px' }}>
                        <div style={{ width: '44px', height: '44px', borderRadius: '50%', background: '#fef3c7', color: '#b45309', display: 'grid', placeItems: 'center', fontSize: '24px', flexShrink: 0 }}>
                          📱
                        </div>
                        <div>
                          <strong style={{ color: '#92400e', fontSize: '16px', display: 'block', marginBottom: '4px' }}>
                            {userProfile.telefono ? 'Modificar número de WhatsApp' : 'Paso Requerido: Ingresa tu número de WhatsApp'}
                          </strong>
                          <p style={{ margin: 0, color: '#78350f', fontSize: '13px', lineHeight: 1.5 }}>
                            Para recibir las preguntas de Mercado Libre directamente en tu celular, ingresa el número con código de país (ejemplo: <code>+54 9 11 1234-5678</code>).
                            <br />
                            <strong>Recién cuando guardes el número tu cuenta estará lista para recibir notificaciones.</strong>
                          </p>
                        </div>
                      </div>

                      <form onSubmit={handleSavePhone} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
                        <input
                          type="tel"
                          required
                          value={phoneInput}
                          onChange={(e) => setPhoneInput(e.target.value)}
                          placeholder="Ej: +54 9 11 1234-5678"
                          style={{
                            flex: '1 1 240px',
                            padding: '12px 16px',
                            borderRadius: '10px',
                            border: '1.5px solid #d97706',
                            fontSize: '15px',
                            outline: 'none',
                            background: '#fff',
                            color: '#1e293b',
                            fontWeight: 600,
                          }}
                        />
                        <button
                          type="submit"
                          disabled={savingPhone || !phoneInput.trim()}
                          className="primary"
                          style={{ padding: '12px 24px', fontSize: '14px', whiteSpace: 'nowrap' }}
                        >
                          {savingPhone ? 'Guardando...' : 'Guardar y Activar Notificaciones'}
                        </button>
                        {isEditingPhone && userProfile.telefono && (
                          <button
                            type="button"
                            onClick={() => { setIsEditingPhone(false); setPhoneInput(userProfile.telefono || ''); }}
                            style={{ padding: '12px 18px', background: '#f1f5f9', border: '1px solid #cbd5e1', borderRadius: '10px', fontSize: '13px', color: '#475569', fontWeight: 600, cursor: 'pointer' }}
                          >
                            Cancelar
                          </button>
                        )}
                      </form>

                      <div style={{ marginTop: '14px', padding: '10px 14px', background: '#fef3c7', borderRadius: '8px', fontSize: '12px', color: '#92400e', display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ fontSize: '16px' }}>⚠️</span>
                        <span><strong>Estado actual:</strong> Pendiente de número de WhatsApp. Las alertas NO se enviarán hasta completar este paso.</span>
                      </div>
                    </div>
                  ) : (
                    <div style={{
                      background: userProfile.active !== false ? '#e6f7ee' : '#fffbeb',
                      border: `1px solid ${userProfile.active !== false ? '#c3edd7' : '#fcd34d'}`,
                      borderRadius: '14px',
                      padding: '20px 24px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '16px',
                      marginTop: '16px',
                      flexWrap: 'wrap',
                      transition: 'all 0.2s ease',
                    }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                        <div style={{
                          width: '44px',
                          height: '44px',
                          borderRadius: '50%',
                          background: userProfile.active !== false ? '#16a765' : '#f59e0b',
                          color: '#fff',
                          display: 'grid',
                          placeItems: 'center',
                          fontSize: '22px',
                          flexShrink: 0
                        }}>
                          {userProfile.active !== false ? '✓' : '⏸️'}
                        </div>
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <strong style={{ color: userProfile.active !== false ? '#0d8b53' : '#92400e', fontSize: '15px' }}>
                              {userProfile.active !== false ? 'Cuenta lista para recibir notificaciones' : 'Notificaciones de WhatsApp pausadas'}
                            </strong>
                            <span style={{
                              background: userProfile.active !== false ? '#c3edd7' : '#fef3c7',
                              color: userProfile.active !== false ? '#0d8b53' : '#b45309',
                              fontSize: '11px',
                              fontWeight: 800,
                              padding: '2px 8px',
                              borderRadius: '12px',
                              border: `1px solid ${userProfile.active !== false ? '#a7f3d0' : '#fde68a'}`,
                            }}>
                              {userProfile.active !== false ? 'ACTIVA' : 'PAUSADA'}
                            </span>
                          </div>
                          <p style={{ margin: '4px 0 0', color: userProfile.active !== false ? '#2f5944' : '#78350f', fontSize: '13px', lineHeight: 1.4 }}>
                            {userProfile.active !== false
                              ? <>Las preguntas de tus compradores se enviarán a tu WhatsApp: <strong style={{ color: '#0f5132' }}>{userProfile.telefono}</strong></>
                              : <>Tu número está configurado (<strong style={{ color: '#78350f' }}>{userProfile.telefono}</strong>), pero las notificaciones están temporalmente desactivadas.</>}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => { setIsEditingPhone(true); setPhoneInput(userProfile.telefono || ''); }}
                        style={{ background: '#fff', border: '1px solid #cbd5e1', color: '#334155', padding: '8px 16px', borderRadius: '8px', fontSize: '13px', fontWeight: 700, cursor: 'pointer', transition: 'all 0.15s ease' }}
                      >
                        Cambiar número
                      </button>
                    </div>
                  )}

                  {/* Checkbox para Activar / Desactivar Notificaciones (campo boolean 'active' en meli_token) */}
                  <div style={{
                    background: userProfile.active !== false ? '#f0fdf4' : '#fefce8',
                    border: `1.5px solid ${userProfile.active !== false ? '#86efac' : '#fde047'}`,
                    borderRadius: '14px',
                    padding: '18px 22px',
                    marginTop: '14px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '14px',
                    boxShadow: '0 2px 6px rgba(0,0,0,0.02)',
                    transition: 'all 0.2s ease',
                  }}>
                    <label style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '14px',
                      cursor: (!userProfile.telefono || updatingActive) ? 'not-allowed' : 'pointer',
                      margin: 0,
                      userSelect: 'none',
                      flex: '1 1 320px',
                    }}>
                      <input
                        type="checkbox"
                        checked={userProfile.active !== false}
                        disabled={!userProfile.telefono || updatingActive}
                        onChange={(e) => handleToggleActive(e.target.checked)}
                        style={{
                          width: '24px',
                          height: '24px',
                          accentColor: '#16a765',
                          cursor: (!userProfile.telefono || updatingActive) ? 'not-allowed' : 'pointer',
                          flexShrink: 0,
                        }}
                      />
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <strong style={{ fontSize: '15px', color: '#1e293b' }}>
                            Recibir notificaciones por WhatsApp
                          </strong>
                          <span style={{
                            background: userProfile.active !== false ? '#dcfce7' : '#fef3c7',
                            color: userProfile.active !== false ? '#15803d' : '#b45309',
                            fontSize: '11px',
                            fontWeight: 800,
                            padding: '2px 8px',
                            borderRadius: '12px',
                            border: `1px solid ${userProfile.active !== false ? '#bbf7d0' : '#fde68a'}`,
                          }}>
                            {userProfile.active !== false ? '🟢 ACTIVADO' : '⏸️ DESACTIVADO'}
                          </span>
                        </div>
                        <p style={{ margin: '3px 0 0', fontSize: '13px', color: userProfile.active !== false ? '#166534' : '#92400e', lineHeight: 1.4 }}>
                          {!userProfile.telefono
                            ? 'Debes ingresar tu número de WhatsApp arriba para poder activar las notificaciones.'
                            : userProfile.active !== false
                            ? 'Activo: cada nueva pregunta o evento de Mercado Libre se enviará a tu WhatsApp. Desmarca para pausar.'
                            : 'Pausado: el servicio está desactivado. Marca la casilla para reactivar el envío a tu WhatsApp.'}
                        </p>
                      </div>
                    </label>

                    {updatingActive && (
                      <span style={{ fontSize: '12px', color: '#64748b', fontStyle: 'italic', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ display: 'inline-block', width: '10px', height: '10px', border: '2px solid #16a765', borderTopColor: 'transparent', borderRadius: '50%', animation: 'spin 0.8s linear infinite' }}></span>
                        Guardando en meli_token...
                      </span>
                    )}
                  </div>

                  <div style={{ marginTop: '28px', paddingTop: '20px', borderTop: '1px solid #e5ebef', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
                    <button
                      type="button"
                      disabled={disconnecting}
                      onClick={() => setShowConfirmDisconnectModal(true)}
                      style={{
                        background: '#fff5f5',
                        border: '1px solid #fecaca',
                        padding: '9px 16px',
                        borderRadius: '8px',
                        fontSize: '13px',
                        fontWeight: 700,
                        color: '#dc2626',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <span>🗑️</span>
                      <span>Eliminar y desconectar</span>
                    </button>
                    <a
                      href="/"
                      onClick={(e) => { e.preventDefault(); navigateTo('home'); }}
                      className="primary"
                      style={{ padding: '10px 18px', fontSize: '14px' }}
                    >
                      Ir a la portada
                    </a>
                  </div>
                </div>
              ) : (
                <div style={{ background: '#fff', border: '1px solid #e5ebef', borderRadius: '16px', padding: '40px', textAlign: 'center' }}>
                  <div style={{ width: '56px', height: '56px', borderRadius: '50%', background: '#fef9c3', color: '#854d0e', display: 'grid', placeItems: 'center', fontSize: '26px', margin: '0 auto 16px' }}>
                    🤝
                  </div>
                  <h3 style={{ margin: '0 0 10px', color: '#172b3d', fontSize: '20px' }}>
                    No hay cuenta de Mercado Libre vinculada a tu usuario
                  </h3>
                  <p style={{ color: '#637487', fontSize: '14px', marginBottom: '24px', maxWidth: '440px', marginInline: 'auto' }}>
                    Tu cuenta (<strong>{user.email}</strong>) aún no tiene una tienda de Mercado Libre asociada.
                    Haz clic en el botón para conectarla y empezar a recibir preguntas en WhatsApp.
                  </p>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', alignItems: 'center' }}>
                    <button
                      type="button"
                      onClick={handleStartAuth}
                      disabled={loading}
                      className="primary"
                      style={{
                        marginInline: 'auto',
                        cursor: 'pointer',
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        gap: '8px',
                        padding: '12px 24px',
                        fontSize: '15px',
                        fontWeight: 700,
                      }}
                    >
                      {loading ? 'Abriendo Mercado Libre...' : '🔗 Conectar mi cuenta de Mercado Libre'}
                    </button>
                    <button
                      type="button"
                      disabled={disconnecting}
                      onClick={() => setShowConfirmDisconnectModal(true)}
                      style={{ background: 'none', border: 'none', color: '#dc2626', fontSize: '12px', fontWeight: 700, cursor: 'pointer', textDecoration: 'underline' }}
                    >
                      Eliminar usuario y cerrar sesión
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </main>

        {/* Modal de confirmación para Eliminar y Desconectar */}
        {showConfirmDisconnectModal && (
          <div style={{ position: 'fixed', inset: 0, background: 'rgba(15, 23, 42, 0.65)', backdropFilter: 'blur(4px)', zIndex: 100, display: 'grid', placeItems: 'center', padding: '20px' }}>
            <div style={{ background: '#fff', borderRadius: '16px', maxWidth: '440px', width: '100%', padding: '28px', boxShadow: '0 20px 40px rgba(0,0,0,0.2)', border: '1px solid #fee2e2' }}>
              <div style={{ width: '48px', height: '48px', borderRadius: '50%', background: '#fee2e2', color: '#dc2626', display: 'grid', placeItems: 'center', fontSize: '24px', margin: '0 auto 16px' }}>
                ⚠️
              </div>
              <h3 style={{ margin: '0 0 8px', fontSize: '18px', fontWeight: 800, color: '#172b3d', textAlign: 'center' }}>
                ¿Eliminar y desconectar cuenta?
              </h3>
              <p style={{ margin: '0 0 24px', fontSize: '13px', color: '#637487', textAlign: 'center', lineHeight: 1.5 }}>
                Esta acción desconectará tu perfil de vendedor de Mercado Libre, revocará la integración y <strong>eliminará permanentemente tu usuario</strong> de la aplicación.
              </p>
              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  type="button"
                  disabled={disconnecting}
                  onClick={() => setShowConfirmDisconnectModal(false)}
                  style={{ flex: 1, padding: '10px', background: '#f1f5f9', border: '1px solid #cbd5e1', borderRadius: '8px', fontSize: '13px', fontWeight: 700, color: '#475569', cursor: 'pointer' }}
                >
                  Cancelar
                </button>
                <button
                  type="button"
                  disabled={disconnecting}
                  onClick={handleDisconnectAndDelete}
                  style={{ flex: 1, padding: '10px', background: '#dc2626', border: 'none', borderRadius: '8px', fontSize: '13px', fontWeight: 700, color: '#fff', cursor: 'pointer' }}
                >
                  {disconnecting ? 'Eliminando...' : 'Sí, eliminar y desconectar'}
                </button>
              </div>
            </div>
          </div>
        )}

        <footer>
          <div className="wrap footer-inner">
            <div>
              <strong>ML → WhatsApp</strong>
              <span style={{ marginLeft: '12px' }}>Las preguntas de tus compradores, donde las necesitás.</span>
            </div>
            {isUserAdmin && (
              <a
                href="/settings"
                onClick={(e) => { e.preventDefault(); navigateTo('settings'); }}
                style={{ color: '#94a3b8', fontSize: '11px', textDecoration: 'underline' }}
              >
                Configuración (/settings)
              </a>
            )}
          </div>
        </footer>
      </div>
    );
  }

  // =========================================================================
  // VIEW 3: PROTECTED ROUTE (/settings) - ADMIN ONLY
  // =========================================================================
  if (authChecking) {
    return (
      <div className="home-theme">
        <style>{sharedHomeStyles}</style>
        <header>
          <div className="wrap nav">
            <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
              <span className="brand-mark" aria-hidden="true">🤝</span>
              <span>ML <span>→</span> WhatsApp</span>
            </a>
          </div>
        </header>
        <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '60px 0' }}>
          <div style={{ width: '40px', height: '40px', border: '3px solid #f1f5f9', borderTopColor: '#ffe600', borderRadius: '50%', margin: '0 auto', animation: 'spin 1s linear infinite' }} />
        </main>
      </div>
    );
  }

  if (!isUserAdmin) {
    return (
      <div className="home-theme">
        <style>{sharedHomeStyles}</style>
        <header>
          <div className="wrap nav">
            <a className="brand" href="/" onClick={(e) => { e.preventDefault(); navigateTo('home'); }}>
              <span className="brand-mark" aria-hidden="true">🤝</span>
              <span>ML <span>→</span> WhatsApp</span>
            </a>
            <a
              href="/"
              onClick={(e) => { e.preventDefault(); navigateTo(user ? 'admin' : 'home'); }}
              className="nav-cta"
              style={{ padding: '8px 14px', fontSize: '13px' }}
            >
              {user ? 'Ir a mi Panel' : 'Volver a Inicio'}
            </a>
          </div>
        </header>

        <main style={{ minHeight: 'calc(100vh - 160px)', background: '#f5f8fa', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '60px 0' }}>
          <div className="wrap" style={{ textAlign: 'center', maxWidth: '420px' }}>
            <div style={{ fontSize: '64px', fontWeight: 800, color: '#cbd5e1', marginBottom: '8px', lineHeight: 1 }}>
              404
            </div>
            <h2 style={{ fontSize: '22px', fontWeight: 800, color: '#172b3d', margin: '0 0 10px' }}>
              Página no encontrada
            </h2>
            <p style={{ fontSize: '14px', color: '#637487', margin: '0 0 24px', lineHeight: 1.5 }}>
              La página que buscas no existe o no se encuentra disponible.
            </p>
            <button
              onClick={() => navigateTo(user ? 'admin' : 'home')}
              className="primary"
              style={{ marginInline: 'auto' }}
            >
              {user ? 'Ir a mi Panel' : 'Volver a la Portada'}
            </button>
          </div>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-amber-400 selection:text-slate-950 p-4 sm:p-8">
      {/* Toast Alert */}
      {toast && (
        <div
          role="alert"
          className={`fixed top-4 right-4 z-50 flex items-center gap-3 px-4 py-3 rounded-xl shadow-2xl border text-sm backdrop-blur transition-all max-w-md ${
            toast.type === 'success'
              ? 'bg-emerald-950/95 border-emerald-500/50 text-emerald-200'
              : toast.type === 'error'
              ? 'bg-rose-950/95 border-rose-500/50 text-rose-200'
              : 'bg-amber-950/95 border-amber-500/50 text-amber-200'
          }`}
        >
          {toast.type === 'success' && <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />}
          {toast.type === 'error' && <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />}
          {toast.type === 'info' && <ShieldCheck className="w-5 h-5 text-amber-400 shrink-0" />}
          <div className="flex-1 font-medium">{toast.message}</div>
          <button onClick={() => setToast(null)} className="opacity-70 hover:opacity-100 ml-2">✕</button>
        </div>
      )}

      <div className="max-w-4xl mx-auto space-y-6">
        {/* Navigation Bar in /settings */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
          <div className="flex items-center gap-3">
            <button
              onClick={() => navigateTo('home')}
              className="w-10 h-10 rounded-xl bg-amber-400 text-slate-950 font-black text-xl flex items-center justify-center shadow-lg shadow-amber-400/20 hover:scale-105 transition"
              title="Volver a la portada (/)"
            >
              ML
            </button>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-bold text-white tracking-tight">
                  Configuración & Bóveda
                </h1>
                <span className="text-[11px] font-mono bg-slate-900 border border-slate-800 text-amber-300 px-2 py-0.5 rounded">
                  /settings
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Panel Protegido con Supabase Authentication
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {user ? (
              <div className="flex items-center gap-2 text-xs bg-emerald-950/60 border border-emerald-500/30 px-3 py-1.5 rounded-xl text-emerald-300">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span className="font-mono truncate max-w-xs">{user.email}</span>
                <button
                  onClick={handleSupabaseSignOut}
                  className="ml-2 text-slate-400 hover:text-rose-400 transition"
                  title="Cerrar sesión de Supabase"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              </div>
            ) : (
              <div className="flex items-center gap-2 text-xs bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-xl text-slate-400">
                <Lock className="w-3.5 h-3.5 text-amber-400" />
                <span>Ruta protegida</span>
              </div>
            )}

            <button
              onClick={() => navigateTo('home')}
              className="bg-slate-900 hover:bg-slate-850 text-slate-200 border border-slate-800 px-3 py-2 rounded-xl text-xs font-semibold transition flex items-center gap-1.5"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Volver a Portada</span>
            </button>
          </div>
        </header>

        {/* If Supabase is NOT configured at all on backend */}
        {!supabaseConfig?.isConfigured && !authChecking && (
          <div className="bg-slate-900 border-2 border-amber-400/40 rounded-2xl p-6 shadow-xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-amber-400/20 text-amber-400 flex items-center justify-center">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-white text-base">Configura Supabase para Proteger /settings</h3>
                <p className="text-xs text-slate-400">
                  Ingresa tu Project URL y Anon/Service Key de Supabase para activar la autenticación y proteger esta ruta.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
              <div>
                <label className="block text-xs text-slate-300 font-semibold mb-1">
                  SUPABASE_URL:
                </label>
                <input
                  type="text"
                  placeholder="https://xyzcompany.supabase.co"
                  value={supabaseUrlInput}
                  onChange={(e) => setSupabaseUrlInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-white font-mono focus:ring-1 focus:ring-amber-400 outline-none"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 font-semibold mb-1">
                  SUPABASE_KEY (Anon / Service Role):
                </label>
                <input
                  type="password"
                  placeholder="eyJhbGciOi..."
                  value={supabaseKeyInput}
                  onChange={(e) => setSupabaseKeyInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-white font-mono focus:ring-1 focus:ring-amber-400 outline-none"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                onClick={handleSaveConfig}
                disabled={savingConfig || !supabaseUrlInput || !supabaseKeyInput}
                className="bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold px-4 py-2 rounded-xl text-xs transition disabled:opacity-50"
              >
                {savingConfig ? 'Guardando...' : 'Conectar Supabase y Activar Protección'}
              </button>
            </div>
          </div>
        )}

        {/* If Supabase IS configured but user is NOT authenticated -> Show Supabase Login Gate */}
        {supabaseConfig?.isConfigured && !user && (
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl max-w-md mx-auto space-y-6">
            <div className="text-center space-y-2">
              <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 flex items-center justify-center mx-auto shadow-inner">
                <Lock className="w-6 h-6" />
              </div>
              <h2 className="text-xl font-bold text-white">Acceso Protegido con Supabase</h2>
              <p className="text-xs text-slate-400">
                La ruta <code className="text-amber-400 bg-slate-950 px-1 py-0.5 rounded">/settings</code> requiere inicio de sesión con tu proyecto de Supabase.
              </p>
            </div>

            {/* Tabs for Login / Signup / Magic Link */}
            <div className="flex bg-slate-950 border border-slate-800 p-1 rounded-xl text-xs">
              <button
                type="button"
                onClick={() => { setAuthMode('login'); setAuthError(null); }}
                className={`flex-1 py-1.5 font-semibold rounded-lg transition ${
                  authMode === 'login' ? 'bg-amber-400 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'
                }`}
              >
                Iniciar Sesión
              </button>
              <button
                type="button"
                onClick={() => { setAuthMode('signup'); setAuthError(null); }}
                className={`flex-1 py-1.5 font-semibold rounded-lg transition ${
                  authMode === 'signup' ? 'bg-amber-400 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'
                }`}
              >
                Registrarse
              </button>
              <button
                type="button"
                onClick={() => { setAuthMode('magic'); setAuthError(null); }}
                className={`flex-1 py-1.5 font-semibold rounded-lg transition ${
                  authMode === 'magic' ? 'bg-amber-400 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'
                }`}
              >
                Magic Link
              </button>
            </div>

            {/* Feedback Alerts */}
            {authError && (
              <div className="bg-rose-950/80 border border-rose-500/50 p-3 rounded-xl text-xs text-rose-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
                <span>{authError}</span>
              </div>
            )}
            {authSuccessMsg && (
              <div className="bg-emerald-950/80 border border-emerald-500/50 p-3 rounded-xl text-xs text-emerald-200 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                <span>{authSuccessMsg}</span>
              </div>
            )}

            {/* Auth Form */}
            <form onSubmit={handleSupabaseSignIn} className="space-y-4">
              <div>
                <label className="block text-xs text-slate-300 font-semibold mb-1">
                  Correo Electrónico:
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="email"
                    required
                    placeholder="tu-correo@ejemplo.com"
                    value={authEmail}
                    onChange={(e) => setAuthEmail(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-9 pr-3 py-2.5 text-xs text-white focus:outline-none focus:ring-1 focus:ring-amber-400"
                  />
                </div>
              </div>

              {authMode !== 'magic' && (
                <div>
                  <label className="block text-xs text-slate-300 font-semibold mb-1">
                    Contraseña:
                  </label>
                  <div className="relative">
                    <Key className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="password"
                      required
                      placeholder="••••••••"
                      value={authPassword}
                      onChange={(e) => setAuthPassword(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-9 pr-3 py-2.5 text-xs text-white focus:outline-none focus:ring-1 focus:ring-amber-400"
                    />
                  </div>
                </div>
              )}

              <button
                type="submit"
                disabled={authLoading}
                className="w-full bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold py-2.5 rounded-xl text-xs transition flex items-center justify-center gap-2 shadow-lg shadow-amber-400/20 disabled:opacity-50"
              >
                <LogIn className="w-4 h-4" />
                <span>
                  {authLoading
                    ? 'Verificando con Supabase...'
                    : authMode === 'login'
                    ? 'Iniciar Sesión'
                    : authMode === 'signup'
                    ? 'Crear Cuenta en Supabase'
                    : 'Enviar Enlace Mágico'}
                </span>
              </button>
            </form>

            <div className="text-center pt-2">
              <button
                type="button"
                onClick={() => navigateTo('home')}
                className="text-xs text-slate-400 hover:text-white"
              >
                ← Volver a la portada
              </button>
            </div>
          </div>
        )}

        {/* When USER IS AUTHENTICATED AND IS ADMIN -> RENDER THE COMPLETE SETTINGS & VAULT */}
        {user && isUserAdmin && (
          <div className="space-y-6">
            {/* 1. CALLBACK URL */}
            <div className="bg-slate-900 border-2 border-amber-400/40 rounded-2xl p-6 shadow-xl relative overflow-hidden">
              <div className="flex items-start justify-between gap-4 mb-3">
                <div>
                  <span className="text-xs uppercase font-mono tracking-wider text-amber-400 font-bold bg-amber-400/10 px-2 py-0.5 rounded border border-amber-400/20">
                    Callback URL Requerida
                  </span>
                  <h2 className="text-lg font-bold text-white mt-1">
                    Redirect URI de Mercado Libre
                  </h2>
                </div>
                <a
                  href="https://developers.mercadolibre.com.ar/devcenter"
                  target="_blank"
                  rel="noreferrer"
                  className="text-xs text-amber-400 hover:underline flex items-center gap-1 font-semibold"
                >
                  <span>Ir a DevCenter</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>

              <p className="text-xs text-slate-300 mb-4 leading-relaxed">
                Copia esta URL exacta y agrégala en el campo <strong>Redirect URI</strong> de tu aplicación en el panel de desarrolladores de Mercado Libre:
              </p>

              <div className="space-y-3 font-mono text-xs">
                {/* Dev URL */}
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <span className="text-[10px] text-slate-500 font-sans block mb-0.5 uppercase tracking-wider font-semibold">
                      URL de Desarrollo (Actual):
                    </span>
                    <span className="text-amber-300 font-semibold break-all select-all">
                      {devCallbackUrl}
                    </span>
                  </div>
                  <button
                    onClick={() => copyToClipboard(devCallbackUrl, 'dev-url')}
                    className="bg-amber-400 hover:bg-amber-300 text-slate-950 px-3 py-2 rounded-lg font-bold font-sans text-xs flex items-center gap-1.5 shrink-0 transition"
                    title="Copiar URL de Callback"
                  >
                    {copiedKey === 'dev-url' ? (
                      <>
                        <Check className="w-4 h-4 text-emerald-950" />
                        <span>¡Copiada!</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-4 h-4" />
                        <span>Copiar URL</span>
                      </>
                    )}
                  </button>
                </div>

                {/* Prod URL */}
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <span className="text-[10px] text-slate-500 font-sans block mb-0.5 uppercase tracking-wider font-semibold">
                      URL de Producción / Compartida:
                    </span>
                    <span className="text-slate-300 break-all select-all">
                      {prodCallbackUrl}
                    </span>
                  </div>
                  <button
                    onClick={() => copyToClipboard(prodCallbackUrl, 'prod-url')}
                    className="bg-slate-800 hover:bg-slate-750 text-slate-200 px-3 py-2 rounded-lg font-semibold font-sans text-xs flex items-center gap-1.5 shrink-0 transition border border-slate-700"
                    title="Copiar URL Compartida"
                  >
                    {copiedKey === 'prod-url' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    <span>Copiar</span>
                  </button>
                </div>
              </div>
            </div>

            {/* 2. CREDENTIALS & AUTHORIZATION */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
              <h2 className="text-base font-bold text-white flex items-center gap-2 mb-3">
                <Key className="w-4 h-4 text-amber-400" />
                <span>Credenciales de la App & Conexión</span>
              </h2>

              <form onSubmit={handleSaveConfig} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs text-slate-400 font-semibold mb-1">
                      Client ID (App ID):
                    </label>
                    <input
                      type="text"
                      placeholder="Ej: 1234567890123456"
                      value={clientId}
                      onChange={(e) => setClientId(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white font-mono focus:outline-none focus:ring-1 focus:ring-amber-400"
                    />
                  </div>

                  <div>
                    <label className="block text-xs text-slate-400 font-semibold mb-1">
                      Client Secret:
                    </label>
                    <input
                      type="password"
                      placeholder={hasSecretConfigured ? '•••••••••••••••• (Guardado)' : 'Ingresa tu Client Secret'}
                      value={clientSecret}
                      onChange={(e) => setClientSecret(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white font-mono focus:outline-none focus:ring-1 focus:ring-amber-400"
                    />
                  </div>

                  <div>
                    <label className="block text-xs text-slate-400 font-semibold mb-1">
                      País:
                    </label>
                    <select
                      value={country}
                      onChange={(e) => setCountry(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:ring-1 focus:ring-amber-400 font-semibold"
                    >
                      <option value="ar">🇦🇷 Argentina (MLA)</option>
                      <option value="mx">🇲🇽 México (MLM)</option>
                      <option value="br">🇧🇷 Brasil (MLB)</option>
                      <option value="cl">🇨🇱 Chile (MLC)</option>
                      <option value="co">🇨🇴 Colombia (MCO)</option>
                      <option value="uy">🇺🇾 Uruguay (MLU)</option>
                      <option value="pe">🇵🇪 Perú (MPE)</option>
                    </select>
                  </div>
                </div>

                {/* Supabase Integration Section */}
                <div className="pt-3 border-t border-slate-800 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Database className="w-4 h-4 text-emerald-400" />
                      <span className="text-xs font-bold text-white">Sincronización con Supabase (PostgreSQL)</span>
                      <span className="text-[10px] px-2 py-0.5 rounded font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                        ✓ Conectado a Supabase
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => setShowSqlModal(!showSqlModal)}
                      className="text-xs text-amber-400 hover:underline flex items-center gap-1 font-semibold"
                    >
                      <Code2 className="w-3.5 h-3.5" />
                      <span>{showSqlModal ? 'Ocultar CREATE TABLE SQL' : 'Ver CREATE TABLE SQL'}</span>
                    </button>
                  </div>

                  {showSqlModal && (
                    <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between text-[11px] text-slate-400 font-semibold">
                        <span>Pega este código en el SQL Editor de tu panel de Supabase:</span>
                        <button
                          type="button"
                          onClick={() => copyToClipboard(supabaseSqlScript, 'sql-script')}
                          className="text-amber-400 hover:text-amber-300 flex items-center gap-1 font-bold"
                        >
                          {copiedKey === 'sql-script' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          <span>Copiar Script SQL</span>
                        </button>
                      </div>
                      <pre className="text-emerald-300 text-[10px] font-mono overflow-x-auto p-3 bg-slate-900 rounded border border-slate-850">
                        {supabaseSqlScript}
                      </pre>
                    </div>
                  )}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 font-semibold mb-1">
                        SUPABASE_URL (Project URL):
                      </label>
                      <input
                        type="text"
                        placeholder="https://xyzcompany.supabase.co"
                        value={supabaseUrlInput}
                        onChange={(e) => setSupabaseUrlInput(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white font-mono focus:outline-none focus:ring-1 focus:ring-emerald-400"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-400 font-semibold mb-1">
                        SUPABASE_KEY (Service Role o Anon Key):
                      </label>
                      <input
                        type="password"
                        placeholder={supabaseConfig?.isConfigured ? '•••••••••••••••• (Guardado)' : 'eyJh...'}
                        value={supabaseKeyInput}
                        onChange={(e) => setSupabaseKeyInput(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white font-mono focus:outline-none focus:ring-1 focus:ring-emerald-400"
                      />
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                  <button
                    type="submit"
                    disabled={savingConfig}
                    className="bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 px-4 py-2 rounded-xl text-xs font-semibold transition"
                  >
                    {savingConfig ? 'Guardando...' : 'Guardar Credenciales'}
                  </button>

                  <button
                    type="button"
                    onClick={handleStartAuth}
                    disabled={loading}
                    className="bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold px-5 py-2.5 rounded-xl text-xs transition flex items-center gap-2 shadow-lg shadow-amber-400/20 disabled:opacity-50"
                  >
                    <ExternalLink className="w-4 h-4" />
                    <span>Iniciar Autorización con Mercado Libre</span>
                  </button>
                </div>
              </form>
            </div>

            {/* 3. STORED RETURNED DATA IN DATABASE */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-amber-400" />
                    <h2 className="text-base font-bold text-white">
                      Datos Guardados en Base de Datos ({tokens.length})
                    </h2>
                  </div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Tokens guardados localmente con AES-256-GCM y sincronizados en la tabla <code>meli_tokens</code> de Supabase.
                  </p>
                </div>

                {tokens.length > 0 && (
                  <button
                    onClick={handleClearAll}
                    className="text-xs text-rose-400 hover:text-rose-300 flex items-center gap-1 font-semibold"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Vaciar Base de Datos</span>
                  </button>
                )}
              </div>

              {tokens.length === 0 ? (
                <div className="bg-slate-950 border border-slate-850 rounded-xl p-8 text-center space-y-2">
                  <div className="w-10 h-10 rounded-full bg-slate-900 flex items-center justify-center text-slate-500 mx-auto">
                    <Lock className="w-5 h-5" />
                  </div>
                  <h3 className="text-sm font-bold text-white">Esperando autorización</h3>
                  <p className="text-xs text-slate-400 max-w-md mx-auto">
                    Copia la Callback URL de arriba en tu app de Mercado Libre, ingresa tu Client ID y Secret, y haz clic en <strong>Iniciar Autorización con Mercado Libre</strong>.
                  </p>
                </div>
              ) : (
                <div className="space-y-4">
                  {tokens.map((token) => {
                    const isRevealed = revealTokens[token.id];
                    const isExpanded = expandedTokenId === token.id;
                    const accessTokenValue = token.decryptedAccessToken || token.maskedAccessToken || '';
                    const refreshTokenValue = token.decryptedRefreshToken || token.maskedRefreshToken || '';

                    return (
                      <div
                        key={token.id}
                        className="bg-slate-950 border border-slate-800 rounded-xl p-4 shadow-lg space-y-3"
                      >
                        {/* Header info */}
                        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-850 pb-3">
                          <div className="flex items-center gap-2">
                            <span className="w-6 h-6 rounded bg-amber-400 text-slate-950 font-bold text-xs flex items-center justify-center">
                              {token.country ? token.country.toUpperCase() : 'ML'}
                            </span>
                            <div>
                              <div className="font-bold text-xs text-white flex items-center gap-2">
                                <span>{token.nickname || `Usuario ${token.userId}`}</span>
                                <span className="font-mono text-[11px] text-slate-400">
                                  (User ID: {token.userId})
                                </span>
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2">
                            <span className="text-[11px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 px-2 py-0.5 rounded font-mono font-semibold">
                              🔒 Cifrado AES-256 en DB
                            </span>
                            <button
                              onClick={() => handleRefreshToken(token.id)}
                              disabled={refreshingId === token.id}
                              className="bg-slate-900 hover:bg-slate-850 border border-slate-850 text-amber-300 text-[11px] px-2.5 py-1 rounded font-semibold flex items-center gap-1 transition"
                              title="Rotar y renovar token con refresh_token"
                            >
                              <RefreshCw className={`w-3 h-3 ${refreshingId === token.id ? 'animate-spin' : ''}`} />
                              <span>Renovar</span>
                            </button>
                            <button
                              onClick={() => handleDeleteToken(token.id)}
                              className="text-slate-500 hover:text-rose-400 p-1"
                              title="Eliminar de la DB"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>

                        {/* Tokens display */}
                        <div className="space-y-2 text-xs font-mono">
                          {/* Access Token */}
                          <div className="bg-slate-900 p-3 rounded-lg border border-slate-850">
                            <div className="flex items-center justify-between text-slate-400 text-[11px] mb-1 font-sans">
                              <span className="font-semibold text-slate-300">Access Token:</span>
                              <div className="flex items-center gap-2">
                                <button
                                  onClick={() => toggleReveal(token.id)}
                                  className="text-amber-400 hover:underline flex items-center gap-1"
                                >
                                  {isRevealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                                  <span>{isRevealed ? 'Ocultar' : 'Revelar'}</span>
                                </button>
                                <button
                                  onClick={() => copyToClipboard(accessTokenValue, `acc-${token.id}`)}
                                  className="text-slate-400 hover:text-white flex items-center gap-1"
                                >
                                  {copiedKey === `acc-${token.id}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                  <span>Copiar</span>
                                </button>
                              </div>
                            </div>
                            <div className="text-emerald-300 break-all select-all font-mono text-[11px] bg-slate-950 p-2 rounded border border-slate-800">
                              {isRevealed ? accessTokenValue : (token.maskedAccessToken || '••••••••••••••••••••••••')}
                            </div>
                          </div>

                          {/* Refresh Token */}
                          <div className="bg-slate-900 p-3 rounded-lg border border-slate-850">
                            <div className="flex items-center justify-between text-slate-400 text-[11px] mb-1 font-sans">
                              <span className="font-semibold text-slate-300">Refresh Token (TG-...):</span>
                              {refreshTokenValue ? (
                                <button
                                  onClick={() => copyToClipboard(refreshTokenValue, `ref-${token.id}`)}
                                  className="text-slate-400 hover:text-white flex items-center gap-1"
                                >
                                  {copiedKey === `ref-${token.id}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                  <span>Copiar</span>
                                </button>
                              ) : null}
                            </div>
                            <div className="text-blue-300 break-all select-all font-mono text-[11px] bg-slate-950 p-2 rounded border border-slate-800">
                              {refreshTokenValue ? (
                                isRevealed ? refreshTokenValue : (token.maskedRefreshToken || '••••••••••••••••••••••••')
                              ) : (
                                <span className="text-amber-400/80 font-sans italic text-xs">
                                  No emitido (se requiere autorizar con scope=read%20offline_access)
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        {/* Metadata chips */}
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 pt-1">
                          <div className="flex flex-wrap items-center gap-3">
                            <span><strong>Tipo:</strong> {token.tokenType || 'Bearer'}</span>
                            <span>•</span>
                            <span><strong>Validez:</strong> {token.expiresIn ? `${Math.round(token.expiresIn / 60)} min (21600s)` : '6 horas'}</span>
                            <span>•</span>
                            <span><strong>Scopes:</strong> {token.scope || 'read offline_access write'}</span>
                          </div>

                          <button
                            onClick={() => setExpandedTokenId(isExpanded ? null : token.id)}
                            className="text-amber-400 hover:underline flex items-center gap-1 font-semibold"
                          >
                            <Code2 className="w-3.5 h-3.5" />
                            <span>{isExpanded ? 'Ocultar JSON' : 'Ver JSON Almacenado'}</span>
                          </button>
                        </div>

                        {/* Raw JSON expander */}
                        {isExpanded && (
                          <div className="pt-2">
                            <pre className="bg-slate-900 text-emerald-300 p-3 rounded-lg text-[10px] font-mono overflow-x-auto max-h-60 border border-slate-850">
                              {JSON.stringify(token, null, 2)}
                            </pre>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* 4. DÓNDE SE GUARDA LA DATA */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-3">
              <div className="flex items-center gap-2 text-emerald-400 font-bold text-sm">
                <Database className="w-4 h-4" />
                <span>📁 ¿Dónde se guarda la data?</span>
              </div>

              <div className="text-xs text-slate-300 space-y-2 leading-relaxed">
                <p>
                  Todos los datos obtenidos de Mercado Libre se guardan físicamente en el archivo local y se replican a Supabase:
                </p>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 font-mono text-amber-300 text-[11px] select-all flex items-center justify-between">
                  <span>.data/meli_secure_store.json</span>
                  <a
                    href="/api/database"
                    target="_blank"
                    rel="noreferrer"
                    className="text-xs font-sans text-amber-400 hover:underline flex items-center gap-1 font-semibold ml-2"
                  >
                    <span>Inspeccionar Archivo DB</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
                <p className="text-[11px] text-slate-400">
                  • <strong>Supabase (PostgreSQL):</strong> Almacenado en la tabla <code>meli_tokens</code>.<br />
                  • <strong>Cifrado local:</strong> Se aplica <strong>AES-256-GCM</strong> a los tokens con IV único de 96 bits.<br />
                  • <strong>Escrituras atómicas:</strong> El archivo se escribe de forma atómica para prevenir corrupción de datos en caso de reinicios.
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
