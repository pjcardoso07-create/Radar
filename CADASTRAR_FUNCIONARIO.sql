-- 1) Crie/convide primeiro este e-mail em Supabase > Authentication > Users.
-- 2) Substitua funcionario@exemplo.com pelo e-mail exato do novo funcionário.
-- 3) Ajuste a lista JSON de permissões antes de executar.

insert into public.radar_members
  (org_id, user_id, email, display_name, role, permissions, active)
select
  owner_member.org_id,
  auth_user.id,
  auth_user.email,
  coalesce(auth_user.raw_user_meta_data->>'full_name', split_part(auth_user.email,'@',1)),
  'employee',
  '["vendedor","pedidos","clientes","catalogo","historico"]'::jsonb,
  true
from auth.users auth_user
cross join (
  select org_id
  from public.radar_members
  where lower(email) = lower('radar161920@gmail.com')
    and role = 'owner'
  limit 1
) owner_member
where lower(auth_user.email) = lower('funcionario@exemplo.com')
on conflict (org_id,user_id) do update set
  email = excluded.email,
  display_name = excluded.display_name,
  role = excluded.role,
  permissions = excluded.permissions,
  active = true;

-- Se o comando inserir 0 linhas, confira se o usuário existe em Auth e se o e-mail foi substituído.
