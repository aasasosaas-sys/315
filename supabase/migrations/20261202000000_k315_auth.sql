-- 古文単語315: 学習記録テーブル
create table if not exists public.k315_progress (
  user_id uuid primary key references auth.users(id) on delete cascade default auth.uid(),
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.k315_progress enable row level security;
create policy "k315 select own" on public.k315_progress for select to authenticated using ((select auth.uid()) = user_id);
create policy "k315 insert own" on public.k315_progress for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "k315 update own" on public.k315_progress for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- ID とパスワードでアカウントを作る（メール確認なし。内部では <id>@users.kobun315.app として登録）
create or replace function public.k315_create_account(p_username text, p_password text)
returns text language plpgsql security definer set search_path to '' as $$
declare
  v_name text := lower(trim(p_username));
  v_email text;
  v_id uuid := gen_random_uuid();
begin
  if v_name !~ '^[a-z0-9_-]{3,20}$' then raise exception 'invalid_username' using errcode = '22023'; end if;
  if p_password is null or length(p_password) < 6 or length(p_password) > 72 then raise exception 'weak_password' using errcode = '22023'; end if;
  v_email := v_name || '@users.kobun315.app';
  if exists (select 1 from auth.users where email = v_email) then raise exception 'user_already_exists' using errcode = '23505'; end if;
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
    confirmation_token, recovery_token, email_change_token_new, email_change,
    email_change_token_current, phone_change, phone_change_token, reauthentication_token)
  values ('00000000-0000-0000-0000-000000000000', v_id, 'authenticated', 'authenticated', v_email,
    extensions.crypt(p_password, extensions.gen_salt('bf')), now(),
    '{"provider":"email","providers":["email"]}'::jsonb, jsonb_build_object('username', v_name, 'app', 'kobun315'), now(), now(),
    '', '', '', '', '', '', '', '');
  insert into auth.identities (provider_id, user_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (v_id::text, v_id, jsonb_build_object('sub', v_id::text, 'email', v_email, 'email_verified', true), 'email', now(), now(), now());
  return v_name;
end; $$;
revoke all on function public.k315_create_account(text,text) from public, authenticated;
grant execute on function public.k315_create_account(text,text) to anon;
