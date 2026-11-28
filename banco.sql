-- Execute uma vez no SQL Editor do Supabase.
create table if not exists public.famatek_members (
  user_id uuid primary key references auth.users(id) on delete cascade
);
alter table public.famatek_members enable row level security;
revoke all on public.famatek_members from anon, authenticated;
grant select on public.famatek_members to authenticated;
drop policy if exists member_self on public.famatek_members;
create policy member_self on public.famatek_members for select to authenticated using (user_id = auth.uid());
create table if not exists public.famatek_sales (
  id uuid primary key default gen_random_uuid(),
  sale_date date not null,
  product text not null check (length(trim(product)) > 0),
  qty integer not null check(qty > 0),
  unit_price numeric(14,2) not null check(unit_price >= 0),
  payment text not null default '',
  batch_id uuid,
  created_at timestamptz not null default now()
);
create index if not exists famatek_sales_date on public.famatek_sales(sale_date);
create index if not exists famatek_sales_batch on public.famatek_sales(batch_id);
alter table public.famatek_sales enable row level security;
revoke all on public.famatek_sales from anon, authenticated;
grant select, insert, update, delete on public.famatek_sales to authenticated;
drop policy if exists store_members on public.famatek_sales;
create policy store_members on public.famatek_sales for all to authenticated
using (exists(select 1 from public.famatek_members m where m.user_id = auth.uid()))
with check (exists(select 1 from public.famatek_members m where m.user_id = auth.uid()));
-- Depois de criar cada usuário em Authentication > Users, execute a linha abaixo
-- substituindo o e-mail. Repita para cada funcionário autorizado.
-- insert into public.famatek_members(user_id) select id from auth.users where email = 'SEU_EMAIL' on conflict do nothing;
