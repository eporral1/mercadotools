-- Aplicar antes de habilitar la beta. Requiere un backend con service_role.
-- La beta admite una tienda por cuenta. Si hay duplicados la transacción se revierte.
begin;
alter table public.meli_tokens
  add column if not exists supabase_user_id uuid references auth.users(id),
  add column if not exists refresh_until timestamptz;
create unique index if not exists mt_beta_owner
on public.meli_tokens(supabase_user_id) where supabase_user_id is not null;
alter table public.meli_tokens enable row level security;
drop policy if exists "Permitir operaciones backend en meli_tokens" on public.meli_tokens;
drop policy if exists "Permitir operaciones a service_role y anon" on public.meli_tokens;
revoke all on public.meli_tokens from public, anon, authenticated;
grant select, insert, update, delete on public.meli_tokens to service_role;
commit;
