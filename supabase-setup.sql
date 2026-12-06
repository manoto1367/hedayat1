-- راه‌اندازی شعبه و حساب دانش‌آموزان
-- یک‌بار در Supabase ← SQL Editor اجرا کنید (قابل اجرای دوباره است).

create extension if not exists pgcrypto with schema extensions;

-- ۱) ذخیره شعبه کلاسی دانش‌آموز
alter table public.students add column if not exists branch text;

-- ۲) جدول حساب دانش‌آموزان (دسترسی مستقیم بسته است؛ فقط از طریق توابع پایین)
create table if not exists public.student_accounts(
  student_id   uuid primary key references public.students(id) on delete cascade,
  username     text not null unique,
  pass_hash    text not null,
  fails        int  not null default 0,
  locked_until timestamptz,
  ack_at       timestamptz,
  created_at   timestamptz not null default now()
);
alter table public.student_accounts enable row level security;

-- ۳) بررسی نام کاربری و رمز (۵ بار اشتباه = ۱۰ دقیقه قفل)
create or replace function public._student_check(p_u text, p_p text, out sid uuid, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare a public.student_accounts%rowtype;
begin
  select * into a from public.student_accounts where username = lower(trim(p_u));
  if not found then err := 'bad'; return; end if;
  if a.locked_until is not null and a.locked_until > now() then err := 'locked'; return; end if;
  if a.pass_hash <> crypt(coalesce(p_p,''), a.pass_hash) then
    update public.student_accounts
       set fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
           locked_until = case when fails + 1 >= 5 then now() + interval '10 minutes' else locked_until end
     where student_id = a.student_id;
    err := 'bad'; return;
  end if;
  update public.student_accounts set fails = 0, locked_until = null where student_id = a.student_id;
  sid := a.student_id;
end $$;

-- ۴) ورود دانش‌آموز: فقط اطلاعات خودش را برمی‌گرداند
create or replace function public.student_login(p_username text, p_password text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v record; st public.students%rowtype; sc public.schools%rowtype; sco jsonb; t timestamptz;
begin
  select * into v from public._student_check(p_username, p_password);
  if v.err is not null then return jsonb_build_object('error', v.err); end if;
  select * into st from public.students where id = v.sid;
  select * into sc from public.schools  where id = st.school_id;
  select coalesce(jsonb_object_agg('g' || g, o), '{}'::jsonb) into sco from (
    select grade g, jsonb_object_agg(course_code, score) o
      from public.scores where student_id = st.id group by grade) x;
  select ack_at into t from public.student_accounts where student_id = st.id;
  return jsonb_build_object(
    'name', st.full_name, 'father', st.father_name, 'branch', st.branch,
    'school', jsonb_build_object('n', sc.name, 'm', sc.principal, 'a', sc.advisor, 'g', sc.grade),
    'scores', sco, 'ack_at', t);
end $$;

-- ۵) تأیید «مطالعه کردم» برای قرارداد
create or replace function public.student_ack(p_username text, p_password text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v record; t timestamptz;
begin
  select * into v from public._student_check(p_username, p_password);
  if v.err is not null then return jsonb_build_object('error', v.err); end if;
  update public.student_accounts set ack_at = coalesce(ack_at, now())
   where student_id = v.sid returning ack_at into t;
  return jsonb_build_object('ack_at', t);
end $$;

-- ۶) توابع مخصوص مشاور/مدیر (فقط برای دانش‌آموزان مدرسه‌های خودِ کاربر واردشده)
create or replace function public.teacher_set_accounts(p jsonb)
returns int language plpgsql security definer set search_path = public, extensions as $$
declare r jsonb; sid uuid; n int := 0;
begin
  if auth.uid() is null then raise exception 'login required'; end if;
  for r in select * from jsonb_array_elements(p) loop
    select id into sid from public.students
     where school_id = (r->>'school_id')::uuid and full_name = r->>'full_name'
       and owner_id = auth.uid();
    if sid is null then continue; end if;
    insert into public.student_accounts(student_id, username, pass_hash)
    values (sid, lower(r->>'username'), crypt(r->>'password', gen_salt('bf')))
    on conflict (student_id) do update
      set username = excluded.username, pass_hash = excluded.pass_hash, fails = 0, locked_until = null;
    n := n + 1;
  end loop;
  return n;
end $$;

create or replace function public.teacher_list_accounts(p_school uuid)
returns table(full_name text, username text, ack_at timestamptz)
language plpgsql security definer set search_path = public, extensions as $$
begin
  if auth.uid() is null then raise exception 'login required'; end if;
  return query
    select s.full_name, a.username, a.ack_at
      from public.student_accounts a join public.students s on s.id = a.student_id
     where s.school_id = p_school and s.owner_id = auth.uid();
end $$;

-- ۷) سطح دسترسی توابع
revoke all on function public._student_check(text,text)       from public, anon, authenticated;
revoke all on function public.teacher_set_accounts(jsonb)      from public, anon;
revoke all on function public.teacher_list_accounts(uuid)      from public, anon;
revoke all on function public.student_login(text,text)         from public;
revoke all on function public.student_ack(text,text)           from public;
grant execute on function public.student_login(text,text)      to anon, authenticated;
grant execute on function public.student_ack(text,text)        to anon, authenticated;
grant execute on function public.teacher_set_accounts(jsonb)   to authenticated;
grant execute on function public.teacher_list_accounts(uuid)   to authenticated;
