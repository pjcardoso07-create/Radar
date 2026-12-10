-- R@dar Monitoramento: autenticação, organização, membros e isolamento por RLS.
-- Execute no SQL Editor do projeto ltwsnmevoxggnpqyuvvf.
-- O usuário radar161920@gmail.com deve existir em Authentication > Users.

create extension if not exists pgcrypto;

create table if not exists public.radar_organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists public.radar_members (
  org_id uuid not null references public.radar_organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null,
  display_name text,
  role text not null default 'employee' check (role in ('owner','admin','employee')),
  permissions jsonb not null default '[]'::jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);

create table if not exists public.radar_records (
  org_id uuid not null references public.radar_organizations(id) on delete cascade,
  collection text not null,
  record_id text not null,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (org_id, collection, record_id)
);

-- Compatibilidade com a tabela radar_records criada anteriormente sem org_id.
alter table public.radar_records add column if not exists org_id uuid references public.radar_organizations(id);
alter table public.radar_members add column if not exists email text;
alter table public.radar_members add column if not exists display_name text;
alter table public.radar_members add column if not exists role text not null default 'employee';
alter table public.radar_members add column if not exists permissions jsonb not null default '[]'::jsonb;
alter table public.radar_members add column if not exists active boolean not null default true;

-- Cria a organização e vincula o primeiro administrador informado.
do $$
declare
  v_org uuid;
  v_user uuid;
  v_email text := 'radar161920@gmail.com';
begin
  select id into v_user from auth.users where lower(email) = lower(v_email) limit 1;
  if v_user is null then
    raise exception 'O usuário % não foi encontrado em Authentication > Users. Crie-o primeiro e execute novamente.', v_email;
  end if;

  select id into v_org from public.radar_organizations where name = 'R@dar Monitoramento' limit 1;
  if v_org is null then
    insert into public.radar_organizations(name) values ('R@dar Monitoramento') returning id into v_org;
  end if;

  insert into public.radar_members(org_id,user_id,email,display_name,role,permissions,active)
  values (
    v_org, v_user, v_email, 'Administrador R@dar', 'owner',
    '["vendedor","pedidos","produtos","catalogo","clientes","historico","financas","caixa","crediario","servicos","orcamentos","estatisticas","usuarios","config","delete"]'::jsonb,
    true
  )
  on conflict (org_id,user_id) do update set
    email = excluded.email,
    display_name = excluded.display_name,
    role = 'owner',
    permissions = excluded.permissions,
    active = true;

  update public.radar_records set org_id = v_org where org_id is null;
end $$;

-- A chave primária inclui a organização para isolar os registros.
alter table public.radar_records alter column org_id set not null;
alter table public.radar_records drop constraint if exists radar_records_pkey;
alter table public.radar_records add constraint radar_records_pkey primary key (org_id, collection, record_id);
create index if not exists radar_records_org_collection_idx on public.radar_records(org_id, collection);
create index if not exists radar_members_user_active_idx on public.radar_members(user_id, active);

create or replace function public.radar_is_member(target_org uuid)
returns boolean language sql stable security definer set search_path = public, auth
as $$ select exists (select 1 from public.radar_members m where m.org_id=target_org and m.user_id=auth.uid() and m.active=true); $$;

create or replace function public.radar_is_admin(target_org uuid)
returns boolean language sql stable security definer set search_path = public, auth
as $$ select exists (select 1 from public.radar_members m where m.org_id=target_org and m.user_id=auth.uid() and m.active=true and m.role in ('owner','admin')); $$;

create or replace function public.radar_is_owner(target_org uuid)
returns boolean language sql stable security definer set search_path = public, auth
as $$ select exists (select 1 from public.radar_members m where m.org_id=target_org and m.user_id=auth.uid() and m.active=true and m.role='owner'); $$;

create or replace function public.radar_can_read(target_org uuid, target_collection text)
returns boolean language sql stable security definer set search_path = public, auth
as $$
  select exists (
    select 1 from public.radar_members m
    where m.org_id=target_org and m.user_id=auth.uid() and m.active=true
      and (m.role in ('owner','admin') or target_collection='meta' or case target_collection
        when 'p' then (m.permissions ? 'produtos' or m.permissions ? 'catalogo')
        when 'c' then m.permissions ? 'clientes'
        when 's' then (m.permissions ? 'vendedor' or m.permissions ? 'historico')
        when 'o' then m.permissions ? 'pedidos'
        when 'b' then m.permissions ? 'financas'
        when 'cr' then m.permissions ? 'crediario'
        when 'sv' then m.permissions ? 'servicos'
        when 'or' then m.permissions ? 'orcamentos'
        when 'cx' then m.permissions ? 'caixa'
        else false end)
  );
$$;

create or replace function public.radar_can_write(target_org uuid, target_collection text)
returns boolean language sql stable security definer set search_path = public, auth
as $$
  select exists (
    select 1 from public.radar_members m
    where m.org_id=target_org and m.user_id=auth.uid() and m.active=true
      and (m.role in ('owner','admin') or case target_collection
        when 'p' then (m.permissions ? 'produtos' or m.permissions ? 'catalogo')
        when 'c' then m.permissions ? 'clientes'
        when 's' then m.permissions ? 'vendedor'
        when 'o' then m.permissions ? 'pedidos'
        when 'b' then m.permissions ? 'financas'
        when 'cr' then m.permissions ? 'crediario'
        when 'sv' then m.permissions ? 'servicos'
        when 'or' then m.permissions ? 'orcamentos'
        when 'cx' then m.permissions ? 'caixa'
        else false end)
  );
$$;

create or replace function public.radar_can_delete(target_org uuid, target_collection text)
returns boolean language sql stable security definer set search_path = public, auth
as $$
  select exists (
    select 1 from public.radar_members m
    where m.org_id=target_org and m.user_id=auth.uid() and m.active=true
      and (m.role in ('owner','admin') or (m.permissions ? 'delete' and public.radar_can_write(target_org,target_collection)))
  );
$$;

revoke all on function public.radar_is_member(uuid) from public;
revoke all on function public.radar_is_admin(uuid) from public;
revoke all on function public.radar_is_owner(uuid) from public;
revoke all on function public.radar_can_read(uuid,text) from public;
revoke all on function public.radar_can_write(uuid,text) from public;
revoke all on function public.radar_can_delete(uuid,text) from public;
grant execute on function public.radar_is_member(uuid) to authenticated;
grant execute on function public.radar_is_admin(uuid) to authenticated;
grant execute on function public.radar_is_owner(uuid) to authenticated;
grant execute on function public.radar_can_read(uuid,text) to authenticated;
grant execute on function public.radar_can_write(uuid,text) to authenticated;
grant execute on function public.radar_can_delete(uuid,text) to authenticated;

alter table public.radar_organizations enable row level security;
alter table public.radar_members enable row level security;
alter table public.radar_records enable row level security;

drop policy if exists radar_records_member_access on public.radar_records;
drop policy if exists radar_records_read_scoped on public.radar_records;
drop policy if exists radar_records_insert_scoped on public.radar_records;
drop policy if exists radar_records_update_scoped on public.radar_records;
drop policy if exists radar_records_delete_scoped on public.radar_records;
drop policy if exists radar_members_select_scoped on public.radar_members;
drop policy if exists radar_members_insert_owner on public.radar_members;
drop policy if exists radar_members_update_owner on public.radar_members;
drop policy if exists radar_members_delete_owner on public.radar_members;
drop policy if exists radar_organizations_select_member on public.radar_organizations;

create policy radar_records_read_scoped on public.radar_records for select to authenticated using (public.radar_can_read(org_id,collection));
create policy radar_records_insert_scoped on public.radar_records for insert to authenticated with check (public.radar_can_write(org_id,collection));
create policy radar_records_update_scoped on public.radar_records for update to authenticated using (public.radar_can_write(org_id,collection)) with check (public.radar_can_write(org_id,collection));
create policy radar_records_delete_scoped on public.radar_records for delete to authenticated using (public.radar_can_delete(org_id,collection));

create policy radar_members_select_scoped on public.radar_members for select to authenticated using (user_id=auth.uid() or public.radar_is_admin(org_id));
create policy radar_members_insert_owner on public.radar_members for insert to authenticated with check (public.radar_is_owner(org_id));
create policy radar_members_update_owner on public.radar_members for update to authenticated using (public.radar_is_owner(org_id)) with check (public.radar_is_owner(org_id));
create policy radar_members_delete_owner on public.radar_members for delete to authenticated using (public.radar_is_owner(org_id));
create policy radar_organizations_select_member on public.radar_organizations for select to authenticated using (public.radar_is_member(id));

revoke all on public.radar_records from anon;
revoke all on public.radar_members from anon;
revoke all on public.radar_organizations from anon;
grant select,insert,update,delete on public.radar_records to authenticated;
grant select,insert,update,delete on public.radar_members to authenticated;
grant select on public.radar_organizations to authenticated;

do $$ begin
  alter publication supabase_realtime add table public.radar_records;
exception when duplicate_object then null;
when undefined_object then raise notice 'Publicação supabase_realtime não encontrada; habilite radar_records em Database > Publications.';
end $$;
