-- ادمین اصلی و مدیران مدرسه
-- این فایل روی پروژه Supabase اجرا شده است (قابل اجرای دوباره است). جدول‌ها با پیشوند hd_ ساخته شده‌اند تا با جدول managers موجود تداخل نکنند.
-- پیش‌نیاز: فایل supabase-setup.sql قبلاً اجرا شده باشد.
--
-- مدل کار:
--   * ادمین اصلی = همان حساب ایمیلی که تا حالا با آن وارد «حساب ابری» می‌شدید.
--   * ادمین برای هر مدیر مدرسه «نام کاربری و رمز» می‌سازد، مدرسه‌ها و بخش‌های مجاز را مشخص می‌کند.
--   * مدیر فقط با نام کاربری و رمز وارد می‌شود و فقط به همان مدرسه‌ها و بخش‌ها دسترسی دارد.
--   * مدیران به جدول‌ها دسترسی مستقیم ندارند؛ همه‌چیز از طریق توابع پایین و با بررسی در سمت سرور است.

create extension if not exists pgcrypto with schema extensions;
alter table public.students add column if not exists branch text;
alter table public.students add column if not exists deleted_at timestamptz;

-- ۱) جدول‌ها (همه با RLS بسته؛ فقط از طریق توابع)
create table if not exists public.app_admins(
  user_id    uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.hd_managers(
  id           uuid primary key default gen_random_uuid(),
  admin_id     uuid not null references auth.users(id) on delete cascade,
  username     text not null unique,
  full_name    text not null default '',
  pass_hash    text not null,
  tabs         text[] not null default '{}',
  active       boolean not null default true,
  fails        int not null default 0,
  locked_until timestamptz,
  last_login   timestamptz,
  created_at   timestamptz not null default now()
);

create table if not exists public.hd_manager_schools(
  manager_id uuid not null references public.hd_managers(id) on delete cascade,
  school_id  uuid not null references public.schools(id)  on delete cascade,
  primary key (manager_id, school_id)
);

create table if not exists public.hd_manager_sessions(
  token_hash text primary key,
  manager_id uuid not null references public.hd_managers(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

alter table public.hd_managers         enable row level security;
alter table public.hd_manager_schools  enable row level security;
alter table public.hd_manager_sessions enable row level security;
revoke all on public.hd_managers, public.hd_manager_schools, public.hd_manager_sessions from anon, authenticated;

-- ۲) ادمین اصلی: از جدول app_admins که از قبل در دیتابیس هست استفاده می‌شود.
--    اگر این جدول خالی باشد، اولین حسابی که در برنامه «ادمین اصلی شدن» را بزند ادمین می‌شود.

-- ۳) توابع کمکی داخلی
create or replace function public.is_admin() returns boolean
language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.app_admins where user_id = auth.uid())
$$;

create or replace function public.claim_main_admin() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'login required'; end if;
  if exists(select 1 from public.app_admins) then return false; end if;
  insert into public.app_admins(user_id) values (auth.uid()) on conflict do nothing;
  return true;
end $$;

-- آیا این مدرسه مال این ادمین است؟
create or replace function public._owns_school(p_school uuid, p_uid uuid) returns boolean
language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.schools s where s.id = p_school and to_jsonb(s)->>'owner_id' = p_uid::text)
      or exists(select 1 from public.students t where t.school_id = p_school and t.owner_id = p_uid and t.deleted_at is null)
$$;

-- بررسی توکن مدیر (و در صورت نیاز، دسترسی به یک بخش)
create or replace function public._mgr(p_token text, p_tab text default null) returns public.hd_managers
language plpgsql security definer set search_path = public, extensions as $$
declare m public.hd_managers%rowtype;
begin
  select mm.* into m
    from public.hd_manager_sessions s join public.hd_managers mm on mm.id = s.manager_id
   where s.token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
     and s.expires_at > now();
  if not found or not m.active then raise exception 'unauthorized'; end if;
  if p_tab is not null and not (p_tab = any(m.tabs)) then raise exception 'forbidden'; end if;
  return m;
end $$;

create or replace function public._mgr_school(p_mgr uuid, p_school uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists(select 1 from public.hd_manager_schools where manager_id = p_mgr and school_id = p_school) then
    raise exception 'forbidden';
  end if;
end $$;

-- ۴) توابع ادمین اصلی
create or replace function public.admin_list_managers() returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', m.id, 'username', m.username, 'full_name', m.full_name, 'tabs', to_jsonb(m.tabs),
      'active', m.active, 'last_login', m.last_login,
      'schools', coalesce((select jsonb_agg(ms.school_id) from public.hd_manager_schools ms where ms.manager_id = m.id), '[]'::jsonb)
    ) order by m.created_at, m.id)
    from public.hd_managers m where m.admin_id = auth.uid()), '[]'::jsonb);
end $$;

create or replace function public.admin_save_manager(p jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  mid uuid := nullif(p->>'id', '')::uuid;
  u text := lower(trim(coalesce(p->>'username', '')));
  pw text := nullif(p->>'password', '');
  nm text := trim(coalesce(p->>'full_name', ''));
  tb text[];
  sc uuid[];
  act boolean := coalesce((p->>'active')::boolean, true);
  x uuid;
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  if u !~ '^[a-z0-9._-]{3,24}$' then raise exception 'bad_username'; end if;
  if pw is not null and length(pw) < 6 then raise exception 'short_password'; end if;
  if mid is null and pw is null then raise exception 'short_password'; end if;
  tb := array(select distinct t from jsonb_array_elements_text(coalesce(p->'tabs', '[]'::jsonb)) t
               where t in ('info','sc','an','db','bf','ct','ac'));
  sc := array(select distinct (t)::uuid from jsonb_array_elements_text(coalesce(p->'school_ids', '[]'::jsonb)) t);
  foreach x in array sc loop
    if not public._owns_school(x, auth.uid()) then raise exception 'bad_school'; end if;
  end loop;
  begin
    if mid is null then
      insert into public.hd_managers(admin_id, username, full_name, pass_hash, tabs, active)
      values (auth.uid(), u, nm, crypt(pw, gen_salt('bf')), tb, act) returning id into mid;
    else
      update public.hd_managers
         set username = u, full_name = nm, tabs = tb, active = act,
             pass_hash = case when pw is null then pass_hash else crypt(pw, gen_salt('bf')) end,
             fails = case when pw is null then fails else 0 end,
             locked_until = case when pw is null then locked_until else null end
       where id = mid and admin_id = auth.uid();
      if not found then raise exception 'not_found'; end if;
    end if;
  exception when unique_violation then
    raise exception 'username_taken';
  end;
  delete from public.hd_manager_schools where manager_id = mid;
  if sc <> '{}' then
    insert into public.hd_manager_schools(manager_id, school_id) select mid, unnest(sc);
  end if;
  if pw is not null or not act then
    delete from public.hd_manager_sessions where manager_id = mid;
  end if;
  return jsonb_build_object('id', mid);
end $$;

create or replace function public.admin_delete_manager(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  delete from public.hd_managers where id = p_id and admin_id = auth.uid();
end $$;

-- ۵) ورود و خروج مدیر مدرسه (۵ بار رمز اشتباه = ۱۰ دقیقه قفل)
create or replace function public.manager_login(p_username text, p_password text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare m public.hd_managers%rowtype; tok text;
begin
  select * into m from public.hd_managers where username = lower(trim(coalesce(p_username, '')));
  if not found then return jsonb_build_object('error', 'bad'); end if;
  if m.locked_until is not null and m.locked_until > now() then return jsonb_build_object('error', 'locked'); end if;
  if m.pass_hash <> crypt(coalesce(p_password, ''), m.pass_hash) then
    update public.hd_managers
       set fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
           locked_until = case when fails + 1 >= 5 then now() + interval '10 minutes' else locked_until end
     where id = m.id;
    return jsonb_build_object('error', 'bad');
  end if;
  if not m.active then return jsonb_build_object('error', 'disabled'); end if;
  update public.hd_managers set fails = 0, locked_until = null, last_login = now() where id = m.id;
  delete from public.hd_manager_sessions where expires_at < now();
  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.hd_manager_sessions(token_hash, manager_id, expires_at)
  values (encode(extensions.digest(tok, 'sha256'), 'hex'), m.id, now() + interval '12 hours');
  return jsonb_build_object('token', tok, 'name', m.full_name, 'username', m.username, 'tabs', to_jsonb(m.tabs));
end $$;

create or replace function public.manager_logout(p_token text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from public.hd_manager_sessions where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
end $$;

-- ۶) خواندن داده‌ها: فقط مدرسه‌های واگذارشده؛ نمرات فقط اگر یکی از بخش‌های نمره‌محور مجاز باشد
create or replace function public.manager_pull(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m public.hd_managers%rowtype; need_sc boolean; sch jsonb; sco jsonb := '[]'::jsonb;
begin
  m := public._mgr(p_token);
  need_sc := m.tabs && array['sc','an','db','bf','ct'];
  if cardinality(m.tabs) = 0 then
    sch := '[]'::jsonb;
  else
    select coalesce(jsonb_agg(jsonb_build_object(
        'id', sc.id, 'n', sc.name, 'm', sc.principal, 'a', sc.advisor, 'g', sc.grade,
        'students', coalesce((select jsonb_agg(jsonb_build_object(
              'id', st.id, 'n', st.full_name, 'f', st.father_name, 'b', st.branch) order by st.row_no, st.id)
            from public.students st where st.school_id = sc.id and st.deleted_at is null), '[]'::jsonb)
      ) order by sc.created_at, sc.id), '[]'::jsonb)
      into sch
      from public.schools sc
     where sc.id in (select school_id from public.hd_manager_schools where manager_id = m.id);
    if need_sc then
      select coalesce(jsonb_agg(jsonb_build_object('s', x.student_id, 'g', x.grade, 'c', x.course_code, 'v', x.score)), '[]'::jsonb)
        into sco
        from public.scores x join public.students st on st.id = x.student_id
       where st.deleted_at is null and st.school_id in (select school_id from public.hd_manager_schools where manager_id = m.id);
    end if;
  end if;
  return jsonb_build_object('name', m.full_name, 'tabs', to_jsonb(m.tabs), 'schools', sch, 'scores', sco);
end $$;

-- ۷) مشخصات مدرسه و دانش‌آموزان را فقط ادمین تغییر می‌دهد؛ مدیر حق نوشتن ندارد
create or replace function public.manager_save_school(p_token text, p jsonb) returns void
language plpgsql security definer set search_path = public as $$
begin
  raise exception 'forbidden';
end $$;

create or replace function public.manager_save_students(p_token text, p_school uuid, p jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  raise exception 'forbidden';
end $$;

-- ۸) ذخیره نمرات (بخش sc)
create or replace function public.manager_save_scores(p_token text, p jsonb) returns int
language plpgsql security definer set search_path = public as $$
declare m public.hd_managers%rowtype; n int; has_owner boolean;
begin
  m := public._mgr(p_token, 'sc');
  if jsonb_typeof(p) <> 'array' or jsonb_array_length(p) = 0 then return 0; end if;
  has_owner := exists(select 1 from information_schema.columns
                       where table_schema = 'public' and table_name = 'scores' and column_name = 'owner_id');
  if has_owner then
    execute $q$
      insert into public.scores(student_id, grade, course_code, score, owner_id)
      select r.sid, r.g, r.c, r.val, $2
        from (select (v->>'s')::uuid sid, (v->>'g')::int g, v->>'c' c,
                     least(20, greatest(0, (v->>'v')::numeric)) val
                from jsonb_array_elements($1) v) r
        join public.students st on st.id = r.sid
       where st.deleted_at is null and st.school_id in (select school_id from public.hd_manager_schools where manager_id = $3)
         and r.g in (7, 8, 9)
         and r.c in ('riazi','oloom','ghera','imla','insha','arabi','motale','maaref','kar','honar')
      on conflict (student_id, grade, course_code) do update set score = excluded.score
    $q$ using p, m.admin_id, m.id;
  else
    execute $q$
      insert into public.scores(student_id, grade, course_code, score)
      select r.sid, r.g, r.c, r.val
        from (select (v->>'s')::uuid sid, (v->>'g')::int g, v->>'c' c,
                     least(20, greatest(0, (v->>'v')::numeric)) val
                from jsonb_array_elements($1) v) r
        join public.students st on st.id = r.sid
       where st.deleted_at is null and st.school_id in (select school_id from public.hd_manager_schools where manager_id = $2)
         and r.g in (7, 8, 9)
         and r.c in ('riazi','oloom','ghera','imla','insha','arabi','motale','maaref','kar','honar')
      on conflict (student_id, grade, course_code) do update set score = excluded.score
    $q$ using p, m.id;
  end if;
  get diagnostics n = row_count;
  return n;
end $$;

-- ۹) حساب دانش‌آموزان توسط مدیر (بخش ac)
create or replace function public.mgr_set_accounts(p_token text, p jsonb) returns int
language plpgsql security definer set search_path = public, extensions as $$
declare m public.hd_managers%rowtype; r jsonb; sid uuid; n int := 0;
begin
  m := public._mgr(p_token, 'ac');
  for r in select * from jsonb_array_elements(p) loop
    if not exists(select 1 from public.hd_manager_schools where manager_id = m.id and school_id = (r->>'school_id')::uuid) then continue; end if;
    select id into sid from public.students
     where school_id = (r->>'school_id')::uuid and full_name = r->>'full_name' and deleted_at is null;
    if sid is null then continue; end if;
    insert into public.student_accounts(student_id, username, pass_hash)
    values (sid, lower(r->>'username'), crypt(r->>'password', gen_salt('bf')))
    on conflict (student_id) do update
      set username = excluded.username, pass_hash = excluded.pass_hash, fails = 0, locked_until = null;
    n := n + 1;
  end loop;
  return n;
end $$;

create or replace function public.mgr_list_accounts(p_token text, p_school uuid)
returns table(full_name text, username text, ack_at timestamptz)
language plpgsql security definer set search_path = public as $$
declare m public.hd_managers%rowtype;
begin
  m := public._mgr(p_token, 'ac');
  perform public._mgr_school(m.id, p_school);
  return query
    select s.full_name, a.username, a.ack_at
      from public.student_accounts a join public.students s on s.id = a.student_id
     where s.school_id = p_school and s.deleted_at is null;
end $$;

-- ۱۰) سطح دسترسی توابع
revoke all on function public._owns_school(uuid, uuid)               from public, anon, authenticated;
revoke all on function public._mgr(text, text)                       from public, anon, authenticated;
revoke all on function public._mgr_school(uuid, uuid)                from public, anon, authenticated;
revoke all on function public.is_admin()                             from public, anon;
revoke all on function public.claim_main_admin()                     from public, anon;
revoke all on function public.admin_list_managers()                  from public, anon;
revoke all on function public.admin_save_manager(jsonb)              from public, anon;
revoke all on function public.admin_delete_manager(uuid)             from public, anon;
revoke all on function public.manager_login(text, text)              from public;
revoke all on function public.manager_logout(text)                   from public;
revoke all on function public.manager_pull(text)                     from public;
revoke all on function public.manager_save_school(text, jsonb)       from public;
revoke all on function public.manager_save_students(text, uuid, jsonb) from public;
revoke all on function public.manager_save_scores(text, jsonb)       from public;
revoke all on function public.mgr_set_accounts(text, jsonb)          from public;
revoke all on function public.mgr_list_accounts(text, uuid)          from public;

grant execute on function public.is_admin()                          to authenticated;
grant execute on function public.claim_main_admin()                  to authenticated;
grant execute on function public.admin_list_managers()               to authenticated;
grant execute on function public.admin_save_manager(jsonb)           to authenticated;
grant execute on function public.admin_delete_manager(uuid)          to authenticated;
grant execute on function public.manager_login(text, text)           to anon, authenticated;
grant execute on function public.manager_logout(text)                to anon, authenticated;
grant execute on function public.manager_pull(text)                  to anon, authenticated;
grant execute on function public.manager_save_school(text, jsonb)    to anon, authenticated;
grant execute on function public.manager_save_students(text, uuid, jsonb) to anon, authenticated;
grant execute on function public.manager_save_scores(text, jsonb)    to anon, authenticated;
grant execute on function public.mgr_set_accounts(text, jsonb)       to anon, authenticated;
grant execute on function public.mgr_list_accounts(text, uuid)       to anon, authenticated;
