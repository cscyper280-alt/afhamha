-- =====================================================================
-- Afhamha (افهمها) — database for Supabase
-- Paste this whole file into Supabase > SQL Editor and press RUN (once).
-- It is safe to run again: existing data is kept.
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------- tables
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 2 and 60),
  phone text not null unique,
  role text not null default 'student' check (role in ('student','admin')),
  disabled boolean not null default false,
  flag text,
  lang text not null default 'ar' check (lang in ('ar','en')),
  theme text not null default 'wine' check (theme in ('wine','emerald','night')),
  created_at timestamptz not null default now()
);

create table if not exists public.courses (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  title text not null,
  title_en text,
  description text not null default '',
  icon text not null default 'book',
  price numeric(10,2) check (price is null or price >= 0),
  sort int not null default 0,
  published boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.lessons (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null,
  description text not null default '',
  sort int not null default 0,
  published boolean not null default true,
  has_video boolean not null default false,
  has_file boolean not null default false,
  created_at timestamptz not null default now()
);

-- Video ids and file paths live here. Students have NO access to this table.
create table if not exists public.lesson_media (
  lesson_id uuid primary key references public.lessons(id) on delete cascade,
  provider text check (provider in ('youtube','bunny','vimeo')),
  video_ref text,
  file_path text
);

-- Only a SHA-256 hash of each activation code is stored, never the code.
create table if not exists public.activation_codes (
  id uuid primary key default gen_random_uuid(),
  code_hash text not null unique,
  serial text not null,
  course_id uuid not null references public.courses(id) on delete cascade,
  label text not null default '',
  expires_at timestamptz,
  disabled boolean not null default false,
  redeemed_by uuid references public.profiles(id) on delete set null,
  redeemed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  course_id uuid not null references public.courses(id) on delete cascade,
  method text not null check (method in ('vodafone_cash','instapay','bank','other','gateway')),
  reference text not null default '',
  amount numeric(10,2),
  note text not null default '',
  proof_path text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  provider text not null default 'manual',
  provider_ref text unique,
  reject_reason text,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.enrollments (
  user_id uuid not null references public.profiles(id) on delete cascade,
  course_id uuid not null references public.courses(id) on delete cascade,
  source text not null check (source in ('code','admin','payment')),
  code_id uuid references public.activation_codes(id) on delete set null,
  payment_id uuid references public.payments(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (user_id, course_id)
);

-- One row per login session; used for the 2-device limit.
create table if not exists public.user_sessions (
  session_id uuid primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  device_id text not null,
  device_label text not null default '',
  created_at timestamptz not null default clock_timestamp(),
  last_seen_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoke_reason text
);
create index if not exists user_sessions_user on public.user_sessions(user_id);

create table if not exists public.playback_locks (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  session_id uuid not null,
  lesson_id uuid not null,
  last_ping timestamptz not null default now()
);

create table if not exists public.lesson_progress (
  user_id uuid not null references public.profiles(id) on delete cascade,
  lesson_id uuid not null references public.lessons(id) on delete cascade,
  position numeric not null default 0,
  duration numeric not null default 0,
  watched numeric not null default 0,
  completed_at timestamptz,
  updated_at timestamptz not null default now(),
  primary key (user_id, lesson_id)
);

create table if not exists public.activity_days (
  user_id uuid not null references public.profiles(id) on delete cascade,
  day date not null,
  primary key (user_id, day)
);

create table if not exists public.rate_events (
  id bigint generated always as identity primary key,
  bucket text not null,
  at timestamptz not null default now()
);
create index if not exists rate_events_bucket on public.rate_events(bucket, at);

-- Server-only secrets (e.g. Bunny token key). No client access.
create table if not exists public.app_secrets (key text primary key, value text not null);

-- ---------------------------------------------------------------- helpers
create or replace function public.jwt_session_id() returns uuid language sql stable set search_path = '' as
$$ select nullif(auth.jwt()->>'session_id','')::uuid $$;

create or replace function public.session_ok() returns boolean language sql stable security definer set search_path = '' as
$$ select exists(select 1 from public.user_sessions s join public.profiles p on p.id = s.user_id
     where s.session_id = public.jwt_session_id() and s.user_id = auth.uid()
       and s.revoked_at is null and not p.disabled) $$;

create or replace function public.is_admin() returns boolean language sql stable security definer set search_path = '' as
$$ select public.session_ok() and exists(select 1 from public.profiles where id = auth.uid() and role = 'admin') $$;

create or replace function public.is_enrolled(p_course uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists(select 1 from public.enrollments where user_id = auth.uid() and course_id = p_course) $$;

create or replace function public.require_user() returns uuid language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or not exists(select 1 from public.profiles where id = auth.uid()) then raise exception 'login_required'; end if;
  if exists(select 1 from public.profiles where id = auth.uid() and disabled) then raise exception 'account_disabled'; end if;
  if not public.session_ok() then raise exception 'session_revoked'; end if;
  return auth.uid();
end $$;

create or replace function public.require_admin() returns uuid language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_user();
  if not public.is_admin() then raise exception 'forbidden'; end if;
  return auth.uid();
end $$;

create or replace function public.norm_phone(p text) returns text language sql immutable set search_path = '' as $$
  select case when d like '00%' then substr(d, 3)
              when d ~ '^01[0125][0-9]{8}$' then '2' || d
              when d ~ '^1[0125][0-9]{8}$' then '20' || d
              else d end
  from (select regexp_replace(translate(coalesce(p,''), '٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789'), '[^0-9]', '', 'g') as d) x $$;

create or replace function public.kill_auth_session(p_sid uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from auth.sessions where id = p_sid;
exception when others then null;  -- the app-level revocation above still applies
end $$;

create or replace function public.cairo_today() returns date language sql stable set search_path = '' as
$$ select (now() at time zone 'Africa/Cairo')::date $$;

create or replace function public.streak_of(p_user uuid) returns int language sql stable security definer set search_path = '' as $$
  with d as (select day, day - (row_number() over (order by day))::int as grp from public.activity_days where user_id = p_user),
       last as (select grp, day from d order by day desc limit 1)
  select coalesce((select count(*)::int from d, last where d.grp = last.grp and last.day >= public.cairo_today() - 1), 0) $$;

-- ------------------------------------------------------- devices / profile
-- Called right after login. Max 2 devices: the oldest session is signed out.
create or replace function public.register_session(p_device_id text, p_label text default '') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_uid uuid := auth.uid(); v_sid uuid := public.jwt_session_id(); v_old record;
begin
  if v_uid is null or v_sid is null or not exists(select 1 from public.profiles where id = v_uid) then raise exception 'login_required'; end if;
  if exists(select 1 from public.profiles where id = v_uid and disabled) then raise exception 'account_disabled'; end if;
  if coalesce(char_length(p_device_id), 0) not between 16 and 64 then raise exception 'bad_device'; end if;
  if exists(select 1 from public.user_sessions where session_id = v_sid and revoked_at is not null) then raise exception 'session_revoked'; end if;
  perform 1 from public.profiles where id = v_uid for update;  -- serialise logins
  if exists(select 1 from public.user_sessions where session_id = v_sid) then
    update public.user_sessions set last_seen_at = now() where session_id = v_sid and user_id = v_uid;
    return jsonb_build_object('ok', true);
  end if;
  -- sharing pattern: a 6th different device within 7 days is blocked until the admin resets
  if not exists(select 1 from public.user_sessions where user_id = v_uid and device_id = p_device_id)
     and (select count(distinct device_id) from public.user_sessions where user_id = v_uid and created_at > now() - interval '7 days') >= 5 then
    update public.profiles set flag = 'device_churn' where id = v_uid;
    return jsonb_build_object('ok', false, 'error', 'too_many_new_devices');
  end if;
  update public.user_sessions set revoked_at = now(), revoke_reason = 'replaced'
    where user_id = v_uid and device_id = p_device_id and revoked_at is null;
  insert into public.user_sessions(session_id, user_id, device_id, device_label)
    values (v_sid, v_uid, p_device_id, left(coalesce(p_label,''), 80));
  for v_old in select session_id from public.user_sessions
      where user_id = v_uid and revoked_at is null and session_id <> v_sid
      order by created_at desc offset 1 loop
    update public.user_sessions set revoked_at = now(), revoke_reason = 'device_limit' where session_id = v_old.session_id;
    perform public.kill_auth_session(v_old.session_id);
  end loop;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.me() returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user();
begin
  update public.user_sessions set last_seen_at = now() where session_id = public.jwt_session_id();
  return (select jsonb_build_object('id', id, 'name', name, 'phone', phone, 'role', role, 'lang', lang, 'theme', theme)
          from public.profiles where id = v);
end $$;

create or replace function public.set_prefs(p_lang text, p_theme text) returns void language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user();
begin
  update public.profiles set
    lang = case when p_lang in ('ar','en') then p_lang else lang end,
    theme = case when p_theme in ('wine','emerald','night') then p_theme else theme end
  where id = v;
end $$;

-- ------------------------------------------------------------- catalogue
create or replace function public.catalog() returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', c.id, 'slug', c.slug, 'title', c.title, 'title_en', c.title_en, 'description', c.description,
    'icon', c.icon, 'price', c.price,
    'lessons', (select count(*) from public.lessons l where l.course_id = c.id and l.published),
    'enrolled', public.session_ok() and public.is_enrolled(c.id)
  ) order by c.sort, c.created_at), '[]'::jsonb)
  from public.courses c where c.published $$;

create or replace function public.course_view(p_course uuid) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare c public.courses; v_in boolean;
begin
  select * into c from public.courses where id = p_course and (published or public.is_admin());
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  v_in := public.session_ok() and (public.is_enrolled(c.id) or public.is_admin());
  return jsonb_build_object('ok', true, 'enrolled', v_in,
    'pending', exists(select 1 from public.payments where user_id = auth.uid() and course_id = c.id and status = 'pending'),
    'course', jsonb_build_object('id', c.id, 'slug', c.slug, 'title', c.title, 'title_en', c.title_en,
                                 'description', c.description, 'icon', c.icon, 'price', c.price),
    'lessons', coalesce((select jsonb_agg(jsonb_build_object('id', l.id, 'title', l.title,
        'has_video', l.has_video, 'has_file', l.has_file,
        'done', coalesce(pr.completed_at is not null, false),
        'percent', case when pr.duration > 0 then least(100, round(pr.watched / pr.duration * 100)) else 0 end
      ) order by l.sort, l.created_at)
      from public.lessons l left join public.lesson_progress pr on pr.lesson_id = l.id and pr.user_id = auth.uid() and v_in
      where l.course_id = c.id and l.published), '[]'::jsonb));
end $$;

create or replace function public.lesson_view(p_lesson uuid) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_user(); l public.lessons; c public.courses; v_in boolean; v_next uuid;
begin
  select * into l from public.lessons where id = p_lesson and (published or public.is_admin());
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into c from public.courses where id = l.course_id;
  v_in := public.is_enrolled(c.id) or public.is_admin();
  select id into v_next from public.lessons where course_id = c.id and published and (sort, created_at) > (l.sort, l.created_at)
    order by sort, created_at limit 1;
  return jsonb_build_object('ok', true, 'enrolled', v_in,
    'lesson', jsonb_build_object('id', l.id, 'title', l.title, 'description', case when v_in then l.description else '' end,
                                 'has_video', l.has_video, 'has_file', l.has_file),
    'course', jsonb_build_object('id', c.id, 'title', c.title, 'title_en', c.title_en),
    'next', v_next,
    'done', exists(select 1 from public.lesson_progress where user_id = v and lesson_id = l.id and completed_at is not null));
end $$;

create or replace function public.my_dashboard() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_user();
begin
  return jsonb_build_object(
    'streak', public.streak_of(v),
    'completed', (select count(*) from public.lesson_progress where user_id = v and completed_at is not null),
    'courses', coalesce((select jsonb_agg(jsonb_build_object('id', c.id, 'title', c.title, 'title_en', c.title_en, 'icon', c.icon,
        'total', (select count(*) from public.lessons l where l.course_id = c.id and l.published),
        'done', (select count(*) from public.lessons l join public.lesson_progress p on p.lesson_id = l.id and p.user_id = v
                  where l.course_id = c.id and l.published and p.completed_at is not null)) order by c.sort)
      from public.enrollments e join public.courses c on c.id = e.course_id where e.user_id = v), '[]'::jsonb),
    'next', (select jsonb_build_object('id', l.id, 'title', l.title, 'course', c.title, 'course_en', c.title_en)
      from public.enrollments e join public.courses c on c.id = e.course_id
      join public.lessons l on l.course_id = c.id and l.published
      left join public.lesson_progress p on p.lesson_id = l.id and p.user_id = v
      where e.user_id = v and p.completed_at is null
      order by p.updated_at desc nulls last, c.sort, l.sort, l.created_at limit 1));
end $$;

-- ----------------------------------------------------- video and progress
-- The video id leaves the database ONLY here, after checking enrollment.
create or replace function public.lesson_video(p_lesson uuid) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user(); l public.lessons; m public.lesson_media; v_url text; v_exp bigint; v_key text; v_lib text;
begin
  select * into l from public.lessons where id = p_lesson and (published or public.is_admin());
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  if not (public.is_enrolled(l.course_id) or public.is_admin()) then return jsonb_build_object('ok', false, 'error', 'not_enrolled'); end if;
  select * into m from public.lesson_media where lesson_id = l.id;
  if m.video_ref is null then return jsonb_build_object('ok', false, 'error', 'no_video'); end if;
  if exists(select 1 from public.playback_locks where user_id = v and session_id <> public.jwt_session_id()
            and last_ping > now() - interval '40 seconds') then
    return jsonb_build_object('ok', false, 'error', 'watching_elsewhere');
  end if;
  if m.provider = 'bunny' then
    select value into v_key from public.app_secrets where key = 'bunny_token_key';
    select value into v_lib from public.app_secrets where key = 'bunny_library_id';
    if v_key is null or v_lib is null then return jsonb_build_object('ok', false, 'error', 'provider_not_configured'); end if;
    v_exp := floor(extract(epoch from now()))::bigint + 4 * 3600;
    v_url := 'https://player.mediadelivery.net/embed/' || v_lib || '/' || m.video_ref || '?token='
             || encode(sha256(convert_to(v_key || m.video_ref || v_exp, 'UTF8')), 'hex') || '&expires=' || v_exp;
  end if;
  return jsonb_build_object('ok', true, 'provider', m.provider,
    'ref', case when m.provider = 'bunny' then null else m.video_ref end, 'url', v_url,
    'position', coalesce((select case when duration > 0 and position > duration * 0.95 then 0 else position end
                          from public.lesson_progress where user_id = v and lesson_id = l.id), 0));
end $$;

create or replace function public.save_progress(p_lesson uuid, p_position numeric, p_duration numeric, p_delta numeric, p_playing boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user(); v_course uuid; v_was timestamptz; v_done timestamptz;
begin
  select course_id into v_course from public.lessons where id = p_lesson;
  if v_course is null or not (public.is_enrolled(v_course) or public.is_admin()) then
    return jsonb_build_object('ok', false, 'error', 'not_enrolled');
  end if;
  if p_playing then
    if exists(select 1 from public.playback_locks where user_id = v and session_id <> public.jwt_session_id()
              and last_ping > now() - interval '40 seconds') then
      return jsonb_build_object('ok', false, 'error', 'watching_elsewhere');
    end if;
    insert into public.playback_locks(user_id, session_id, lesson_id) values (v, public.jwt_session_id(), p_lesson)
      on conflict (user_id) do update set session_id = excluded.session_id, lesson_id = excluded.lesson_id, last_ping = now();
  else
    delete from public.playback_locks where user_id = v and session_id = public.jwt_session_id();
  end if;
  select completed_at into v_was from public.lesson_progress where user_id = v and lesson_id = p_lesson;
  insert into public.lesson_progress as lp(user_id, lesson_id, position, duration, watched)
    values (v, p_lesson, greatest(p_position, 0), greatest(p_duration, 0), least(greatest(p_delta, 0), 40))
    on conflict (user_id, lesson_id) do update set position = excluded.position, duration = excluded.duration,
      watched = least(lp.watched + excluded.watched, greatest(excluded.duration, lp.watched)), updated_at = now();
  -- completed after actually watching most of the video (not just skipping to the end)
  update public.lesson_progress set completed_at = now()
    where user_id = v and lesson_id = p_lesson and completed_at is null and duration > 0 and watched >= duration * 0.8
    returning completed_at into v_done;
  insert into public.activity_days values (v, public.cairo_today()) on conflict do nothing;
  return jsonb_build_object('ok', true, 'completed_now', v_done is not null, 'done', v_done is not null or v_was is not null);
end $$;

create or replace function public.lesson_file(p_lesson uuid) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_user(); v_course uuid; v_path text;
begin
  select l.course_id, m.file_path into v_course, v_path from public.lessons l join public.lesson_media m on m.lesson_id = l.id
    where l.id = p_lesson and (l.published or public.is_admin());
  if v_course is null or not (public.is_enrolled(v_course) or public.is_admin()) then
    return jsonb_build_object('ok', false, 'error', 'not_enrolled'); end if;
  if v_path is null then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  return jsonb_build_object('ok', true, 'path', v_path);
end $$;

create or replace function public.complete_reading(p_lesson uuid) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user(); l public.lessons;
begin
  select * into l from public.lessons where id = p_lesson and published;
  if not found or l.has_video or not (public.is_enrolled(l.course_id) or public.is_admin()) then
    return jsonb_build_object('ok', false, 'error', 'not_enrolled'); end if;
  insert into public.lesson_progress(user_id, lesson_id, completed_at) values (v, p_lesson, now())
    on conflict (user_id, lesson_id) do update set completed_at = coalesce(public.lesson_progress.completed_at, now());
  insert into public.activity_days values (v, public.cairo_today()) on conflict do nothing;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.can_read_lesson_file(p_name text) returns boolean language sql stable security definer set search_path = '' as $$
  select public.is_admin() or exists(select 1 from public.lesson_media m join public.lessons l on l.id = m.lesson_id
    where m.file_path = p_name and l.published and public.session_ok() and public.is_enrolled(l.course_id)) $$;

-- ------------------------------------------------------- activation codes
create or replace function public.redeem_code(p_code text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user(); c public.activation_codes; v_hash text; v_bucket text;
begin
  v_bucket := 'redeem:' || v;
  if (select count(*) from public.rate_events where bucket = v_bucket and at > now() - interval '15 minutes') >= 8 then
    return jsonb_build_object('ok', false, 'error', 'too_many_attempts');
  end if;
  v_hash := encode(sha256(convert_to(upper(regexp_replace(translate(coalesce(p_code,''), '٠١٢٣٤٥٦٧٨٩', '0123456789'), '[^A-Za-z0-9]', '', 'g')), 'UTF8')), 'hex');
  select * into c from public.activation_codes where code_hash = v_hash for update;
  if not found or c.disabled then
    insert into public.rate_events(bucket) values (v_bucket);
    return jsonb_build_object('ok', false, 'error', 'invalid_code');
  end if;
  if c.redeemed_at is not null then
    if c.redeemed_by = v then return jsonb_build_object('ok', false, 'error', 'already_yours'); end if;
    insert into public.rate_events(bucket) values (v_bucket);
    return jsonb_build_object('ok', false, 'error', 'code_used');
  end if;
  if c.expires_at is not null and c.expires_at < now() then return jsonb_build_object('ok', false, 'error', 'code_expired'); end if;
  if public.is_enrolled(c.course_id) then return jsonb_build_object('ok', false, 'error', 'already_enrolled'); end if;
  update public.activation_codes set redeemed_by = v, redeemed_at = now() where id = c.id;
  insert into public.enrollments(user_id, course_id, source, code_id) values (v, c.course_id, 'code', c.id);
  return jsonb_build_object('ok', true, 'course', (select jsonb_build_object('id', id, 'title', title, 'title_en', title_en) from public.courses where id = c.course_id));
end $$;

-- --------------------------------------------------------------- payments
create or replace function public.submit_payment(p_course uuid, p_method text, p_reference text, p_amount numeric, p_note text, p_proof text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user();
begin
  if not exists(select 1 from public.courses where id = p_course and published) then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  if public.is_enrolled(p_course) then return jsonb_build_object('ok', false, 'error', 'already_enrolled'); end if;
  if exists(select 1 from public.payments where user_id = v and course_id = p_course and status = 'pending') then
    return jsonb_build_object('ok', false, 'error', 'payment_pending'); end if;
  if (select count(*) from public.payments where user_id = v and created_at > now() - interval '1 day') >= 6 then
    return jsonb_build_object('ok', false, 'error', 'too_many_attempts'); end if;
  if char_length(trim(coalesce(p_reference,''))) < 4 and p_proof is null then return jsonb_build_object('ok', false, 'error', 'proof_required'); end if;
  if p_proof is not null and p_proof not like v || '/%' then return jsonb_build_object('ok', false, 'error', 'proof_required'); end if;
  insert into public.payments(user_id, course_id, method, reference, amount, note, proof_path)
    values (v, p_course, case when p_method in ('vodafone_cash','instapay','bank') then p_method else 'other' end,
            left(trim(coalesce(p_reference,'')), 80), p_amount, left(coalesce(p_note,''), 300), p_proof);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.my_payments() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_user();
begin
  return coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'course', c.title, 'course_en', c.title_en, 'status', p.status,
    'reason', p.reject_reason, 'at', p.created_at) order by p.created_at desc)
    from public.payments p join public.courses c on c.id = p.course_id where p.user_id = v), '[]'::jsonb);
end $$;

-- Hook for a real payment gateway later: only the server function may call it
-- after verifying the gateway's signature.
create or replace function public.gateway_confirm_payment(p_payment uuid, p_provider text, p_ref text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p public.payments;
begin
  select * into p from public.payments where id = p_payment for update;
  if not found or p.status <> 'pending' then return jsonb_build_object('ok', false); end if;
  update public.payments set status = 'approved', provider = p_provider, provider_ref = p_ref, reviewed_at = now() where id = p.id;
  insert into public.enrollments(user_id, course_id, source, payment_id) values (p.user_id, p.course_id, 'payment', p.id) on conflict do nothing;
  return jsonb_build_object('ok', true);
end $$;

-- ------------------------------------------------------------------ Kiko
create or replace function public.kiko_hit() returns boolean language plpgsql security definer set search_path = '' as $$
declare v uuid := public.require_user(); b text := 'kiko:' || auth.uid();
begin
  if (select count(*) from public.rate_events where bucket = b and at > now() - interval '1 hour') >= 25
     or (select count(*) from public.rate_events where bucket = b and at > now() - interval '1 day') >= 80 then return false; end if;
  insert into public.rate_events(bucket) values (b);
  return true;
end $$;

create or replace function public.kiko_context(p_course uuid default null, p_lesson uuid default null) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_user(); l public.lessons; v_course uuid := p_course;
begin
  if p_lesson is not null then
    select * into l from public.lessons where id = p_lesson and published;
    if found then v_course := l.course_id; end if;
  end if;
  return jsonb_build_object(
    'first_name', (select split_part(name, ' ', 1) from public.profiles where id = v),
    'my_courses', (select coalesce(jsonb_agg(c.title), '[]'::jsonb) from public.enrollments e join public.courses c on c.id = e.course_id where e.user_id = v),
    'current_course', (select title from public.courses where id = v_course),
    'lesson_title', l.title,
    'lesson_notes', case when l.id is not null and public.is_enrolled(l.course_id) then left(l.description, 1500) end,
    'completed_lessons', (select count(*) from public.lesson_progress where user_id = v and completed_at is not null),
    'streak_days', public.streak_of(v),
    'next_lesson', public.my_dashboard()->'next'->>'title');
end $$;

-- ----------------------------------------------------------------- admin
create or replace function public.admin_overview() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return jsonb_build_object(
    'students', (select count(*) from public.profiles where role = 'student'),
    'enrollments', (select count(*) from public.enrollments),
    'pending', (select count(*) from public.payments where status = 'pending'),
    'codes_free', (select count(*) from public.activation_codes where redeemed_at is null and not disabled),
    'codes_used', (select count(*) from public.activation_codes where redeemed_at is not null));
end $$;

create or replace function public.admin_students(p_q text default '') returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare q text := '%' || trim(coalesce(p_q,'')) || '%';
begin
  perform public.require_admin();
  return coalesce((select jsonb_agg(x order by x->>'created_at' desc) from (
    select jsonb_build_object('id', p.id, 'name', p.name, 'phone', p.phone, 'disabled', p.disabled, 'flag', p.flag, 'role', p.role,
      'created_at', p.created_at,
      'devices', (select count(*) from public.user_sessions s where s.user_id = p.id and s.revoked_at is null),
      'courses', coalesce((select jsonb_agg(jsonb_build_object('id', c.id, 'title', c.title, 'source', e.source,
                   'code', (select serial from public.activation_codes a where a.id = e.code_id)))
                 from public.enrollments e join public.courses c on c.id = e.course_id where e.user_id = p.id), '[]'::jsonb),
      'paid', (select count(*) from public.payments y where y.user_id = p.id and y.status = 'approved'),
      'pending', (select count(*) from public.payments y where y.user_id = p.id and y.status = 'pending')) as x
    from public.profiles p where p.name ilike q or p.phone like '%' || public.norm_phone(p_q) || '%' and public.norm_phone(p_q) <> '' or trim(coalesce(p_q,'')) = ''
    order by p.created_at desc limit 200) t), '[]'::jsonb);
end $$;

create or replace function public.admin_set_enrollment(p_user uuid, p_course uuid, p_on boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  if p_on then
    insert into public.enrollments(user_id, course_id, source) values (p_user, p_course, 'admin') on conflict do nothing;
  else
    delete from public.enrollments where user_id = p_user and course_id = p_course;
  end if;
end $$;

create or replace function public.admin_reset_devices(p_user uuid) returns void language plpgsql security definer set search_path = '' as $$
declare s record;
begin
  perform public.require_admin();
  for s in select session_id from public.user_sessions where user_id = p_user and session_id <> public.jwt_session_id() loop
    perform public.kill_auth_session(s.session_id);
  end loop;
  -- keep the rows as revoked so old tokens stay rejected; age them out of the 7-day count
  update public.user_sessions set revoked_at = coalesce(revoked_at, now()), revoke_reason = 'admin_reset', created_at = now() - interval '30 days'
    where user_id = p_user and session_id <> public.jwt_session_id();
  delete from public.playback_locks where user_id = p_user;
  update public.profiles set flag = null where id = p_user;
end $$;

create or replace function public.admin_set_disabled(p_user uuid, p_disabled boolean) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  if p_user = auth.uid() then raise exception 'forbidden'; end if;
  update public.profiles set disabled = p_disabled where id = p_user;
  if p_disabled then perform public.admin_reset_devices(p_user); end if;
end $$;

create or replace function public.admin_generate_codes(p_course uuid, p_count int, p_label text default '', p_expires timestamptz default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  abc constant text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';  -- no 0/O, 1/I/L
  v_batch text := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 5));
  v_code text; b int; i int; out jsonb := '[]'::jsonb;
begin
  perform public.require_admin();
  if p_count is null or p_count not between 1 and 500 then return jsonb_build_object('ok', false, 'error', 'bad_count'); end if;
  if not exists(select 1 from public.courses where id = p_course) then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  for i in 1..p_count loop
    v_code := '';
    while length(v_code) < 16 loop
      b := get_byte(extensions.gen_random_bytes(1), 0);
      if b < 248 then v_code := v_code || substr(abc, (b % 31) + 1, 1); end if;
    end loop;
    insert into public.activation_codes(code_hash, serial, course_id, label, expires_at)
      values (encode(sha256(convert_to(v_code, 'UTF8')), 'hex'), v_batch || '-' || lpad(i::text, 3, '0'), p_course, left(coalesce(p_label,''), 60), p_expires);
    out := out || jsonb_build_object('serial', v_batch || '-' || lpad(i::text, 3, '0'),
      'code', substr(v_code,1,4) || '-' || substr(v_code,5,4) || '-' || substr(v_code,9,4) || '-' || substr(v_code,13,4));
  end loop;
  return jsonb_build_object('ok', true, 'codes', out);
end $$;

create or replace function public.admin_codes(p_course uuid default null) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return coalesce((select jsonb_agg(x) from (
    select jsonb_build_object('id', a.id, 'serial', a.serial, 'course', c.title, 'label', a.label, 'expires_at', a.expires_at,
      'disabled', a.disabled, 'redeemed_at', a.redeemed_at, 'by_name', p.name, 'by_phone', p.phone) as x
    from public.activation_codes a join public.courses c on c.id = a.course_id left join public.profiles p on p.id = a.redeemed_by
    where p_course is null or a.course_id = p_course order by a.redeemed_at desc nulls last, a.created_at desc, a.serial limit 500) t), '[]'::jsonb);
end $$;

create or replace function public.admin_disable_code(p_id uuid, p_disabled boolean) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  update public.activation_codes set disabled = p_disabled where id = p_id and redeemed_at is null;
end $$;

create or replace function public.admin_save_course(p_id uuid, p_title text, p_title_en text, p_description text, p_price numeric, p_sort int, p_published boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := p_id;
begin
  perform public.require_admin();
  if char_length(trim(coalesce(p_title,''))) < 2 then return jsonb_build_object('ok', false, 'error', 'title_required'); end if;
  if v is null then
    insert into public.courses(slug, title) values ('c-' || substr(replace(gen_random_uuid()::text,'-',''),1,8), trim(p_title)) returning id into v;
  end if;
  update public.courses set title = trim(p_title), title_en = nullif(trim(coalesce(p_title_en,'')),''), description = coalesce(p_description,''),
    price = p_price, sort = coalesce(p_sort, 0), published = coalesce(p_published, true) where id = v;
  return jsonb_build_object('ok', true, 'id', v);
end $$;

-- Turns any YouTube / Vimeo / Bunny link into {provider, ref}. Null if unknown.
create or replace function public.parse_video(p_link text) returns jsonb language plpgsql immutable set search_path = '' as $$
declare s text := trim(coalesce(p_link,'')); r text; h text;
begin
  r := substring(s from '(?:^|//|\.)(?:youtu\.be/|youtube(?:-nocookie)?\.com/(?:watch\?(?:[^#]*&)?v=|embed/|shorts/|live/|v/))([A-Za-z0-9_-]{11})(?:$|[^A-Za-z0-9_-])');
  if r is null and s ~ '^[A-Za-z0-9_-]{11}$' then r := s; end if;
  if r is not null then return jsonb_build_object('provider', 'youtube', 'ref', r); end if;
  r := substring(s from 'vimeo\.com/(?:video/)?([0-9]{6,12})');
  if r is not null then
    h := coalesce(substring(s from 'vimeo\.com/(?:video/)?[0-9]+/([0-9a-f]{6,})'), substring(s from '[?&]h=([0-9a-f]{6,})'));
    return jsonb_build_object('provider', 'vimeo', 'ref', r || coalesce(':' || h, ''));
  end if;
  r := substring(s from '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})');
  if r is not null then return jsonb_build_object('provider', 'bunny', 'ref', r); end if;
  return null;
end $$;

-- p_video: '' keeps the current video, 'none' removes it, otherwise a link.
create or replace function public.admin_save_lesson(p_id uuid, p_course uuid, p_title text, p_description text, p_sort int, p_published boolean, p_video text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v uuid := p_id; j jsonb;
begin
  perform public.require_admin();
  if char_length(trim(coalesce(p_title,''))) < 2 then return jsonb_build_object('ok', false, 'error', 'title_required'); end if;
  if coalesce(trim(p_video),'') not in ('', 'none') then
    j := public.parse_video(p_video);
    if j is null then return jsonb_build_object('ok', false, 'error', 'bad_video_link'); end if;
  end if;
  if v is null then
    insert into public.lessons(course_id, title) values (p_course, trim(p_title)) returning id into v;
  end if;
  update public.lessons set title = trim(p_title), description = coalesce(p_description,''), sort = coalesce(p_sort, 0),
    published = coalesce(p_published, true) where id = v;
  insert into public.lesson_media(lesson_id) values (v) on conflict do nothing;
  if j is not null then
    update public.lesson_media set provider = j->>'provider', video_ref = j->>'ref' where lesson_id = v;
  elsif trim(coalesce(p_video,'')) = 'none' then
    update public.lesson_media set provider = null, video_ref = null where lesson_id = v;
  end if;
  update public.lessons set has_video = exists(select 1 from public.lesson_media where lesson_id = v and video_ref is not null) where id = v;
  return jsonb_build_object('ok', true, 'id', v, 'video', j);
end $$;

create or replace function public.admin_set_file(p_lesson uuid, p_path text) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  insert into public.lesson_media(lesson_id, file_path) values (p_lesson, nullif(p_path,''))
    on conflict (lesson_id) do update set file_path = excluded.file_path;
  update public.lessons set has_file = nullif(p_path,'') is not null where id = p_lesson;
end $$;

create or replace function public.admin_delete_lesson(p_id uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  delete from public.lessons where id = p_id;
end $$;

create or replace function public.admin_lessons(p_course uuid) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return coalesce((select jsonb_agg(jsonb_build_object('id', l.id, 'title', l.title, 'description', l.description, 'sort', l.sort,
    'published', l.published, 'provider', m.provider, 'ref', m.video_ref, 'has_file', l.has_file) order by l.sort, l.created_at)
    from public.lessons l left join public.lesson_media m on m.lesson_id = l.id where l.course_id = p_course), '[]'::jsonb);
end $$;

create or replace function public.admin_courses() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return coalesce((select jsonb_agg(to_jsonb(c) order by c.sort, c.created_at) from public.courses c), '[]'::jsonb);
end $$;

create or replace function public.admin_payments(p_status text default 'pending') returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return coalesce((select jsonb_agg(x) from (
    select jsonb_build_object('id', y.id, 'name', p.name, 'phone', p.phone, 'course', c.title, 'method', y.method, 'reference', y.reference,
      'amount', y.amount, 'note', y.note, 'proof', y.proof_path, 'status', y.status, 'at', y.created_at) as x
    from public.payments y join public.profiles p on p.id = y.user_id join public.courses c on c.id = y.course_id
    where coalesce(p_status,'') in ('', 'all') or y.status = p_status order by y.created_at desc limit 200) t), '[]'::jsonb);
end $$;

create or replace function public.admin_review_payment(p_id uuid, p_approve boolean, p_reason text default '') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p public.payments;
begin
  perform public.require_admin();
  select * into p from public.payments where id = p_id for update;
  if not found or p.status <> 'pending' then return jsonb_build_object('ok', false, 'error', 'already_reviewed'); end if;
  update public.payments set status = case when p_approve then 'approved' else 'rejected' end,
    reject_reason = case when p_approve then null else left(coalesce(p_reason,''), 200) end, reviewed_at = now() where id = p_id;
  if p_approve then
    insert into public.enrollments(user_id, course_id, source, payment_id) values (p.user_id, p.course_id, 'payment', p.id) on conflict do nothing;
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------- registration
-- Accounts are Supabase Auth users whose internal e-mail is <phone>@this domain.
-- It must match AUTH_EMAIL_DOMAIN in config.js. Do not change it once students exist.
create or replace function public.auth_domain() returns text language sql immutable set search_path = '' as
$$ select 'cscyper280-alt.github.io'::text $$;

create or replace function public.create_my_profile(p_name text, p_lang text default 'ar', p_theme text default 'wine') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v uuid := auth.uid(); v_email text; v_phone text;
begin
  if v is null then raise exception 'login_required'; end if;
  if exists(select 1 from public.profiles where id = v) then return jsonb_build_object('ok', true); end if;
  select lower(email) into v_email from auth.users where id = v;
  v_phone := split_part(coalesce(v_email, ''), '@', 1);
  if v_phone !~ '^[0-9]{10,15}$' or split_part(v_email, '@', 2) <> public.auth_domain() or v_phone <> public.norm_phone(v_phone) then
    return jsonb_build_object('ok', false, 'error', 'bad_account'); end if;
  if char_length(trim(coalesce(p_name, ''))) not between 2 and 60 then return jsonb_build_object('ok', false, 'error', 'bad_name'); end if;
  insert into public.profiles(id, name, phone, lang, theme) values (v, trim(p_name), v_phone,
    case when p_lang = 'en' then 'en' else 'ar' end, case when p_theme in ('wine','emerald','night') then p_theme else 'wine' end)
    on conflict (phone) do nothing;
  if not found then return jsonb_build_object('ok', false, 'error', 'phone_taken'); end if;
  return jsonb_build_object('ok', true);
end $$;

-- Forgotten password: the admin sets a temporary one (bcrypt, same as Supabase Auth).
create or replace function public.admin_set_password(p_user uuid, p_password text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  if char_length(coalesce(p_password, '')) < 8 then return jsonb_build_object('ok', false, 'error', 'weak_password'); end if;
  if not exists(select 1 from public.profiles where id = p_user and role = 'student') then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf', 10)), updated_at = now() where id = p_user;
  perform public.admin_reset_devices(p_user);
  return jsonb_build_object('ok', true);
end $$;

-- --------------------------------------- owner only (run from SQL Editor)
create or replace function public.make_admin(p_phone text) returns text language plpgsql security definer set search_path = '' as $$
begin
  update public.profiles set role = 'admin' where phone = public.norm_phone(p_phone);
  if not found then return 'مفيش حساب بالرقم ده. سجّل في الموقع الأول وبعدين شغّل السطر تاني.'; end if;
  return 'تمام، الحساب بقى أدمن.';
end $$;

create or replace function public.set_secret(p_key text, p_value text) returns void language sql security definer set search_path = '' as
$$ insert into public.app_secrets(key, value) values (p_key, p_value) on conflict (key) do update set value = excluded.value $$;

-- ------------------------------------------------------ Row Level Security
do $$ declare t text; begin
  foreach t in array array['profiles','courses','lessons','lesson_media','activation_codes','payments','enrollments','user_sessions',
                           'playback_locks','lesson_progress','activity_days','rate_events','app_secrets'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end $$;

grant usage on schema public to anon, authenticated, service_role;
grant select on public.courses to anon, authenticated;
grant select on public.lessons to authenticated;
grant select on public.profiles, public.enrollments, public.payments, public.lesson_progress, public.user_sessions to authenticated;

drop policy if exists courses_read on public.courses;
create policy courses_read on public.courses for select to anon, authenticated using (published or public.is_admin());
drop policy if exists lessons_read on public.lessons;
create policy lessons_read on public.lessons for select to authenticated
  using ((published and public.session_ok() and public.is_enrolled(course_id)) or public.is_admin());
drop policy if exists profiles_own on public.profiles;
create policy profiles_own on public.profiles for select to authenticated using ((id = auth.uid() and public.session_ok()) or public.is_admin());
drop policy if exists enrollments_own on public.enrollments;
create policy enrollments_own on public.enrollments for select to authenticated using ((user_id = auth.uid() and public.session_ok()) or public.is_admin());
drop policy if exists payments_own on public.payments;
create policy payments_own on public.payments for select to authenticated using ((user_id = auth.uid() and public.session_ok()) or public.is_admin());
drop policy if exists progress_own on public.lesson_progress;
create policy progress_own on public.lesson_progress for select to authenticated using ((user_id = auth.uid() and public.session_ok()) or public.is_admin());
drop policy if exists sessions_own on public.user_sessions;
create policy sessions_own on public.user_sessions for select to authenticated using ((user_id = auth.uid() and public.session_ok()) or public.is_admin());

-- ------------------------------------------------------ function access
do $$ declare f record; begin
  for f in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.proname = any(array['jwt_session_id','session_ok','is_admin','is_enrolled','require_user','require_admin',
      'norm_phone','kill_auth_session','cairo_today','streak_of','register_session','me','set_prefs','catalog','course_view','lesson_view',
      'my_dashboard','lesson_video','save_progress','lesson_file','complete_reading','can_read_lesson_file','redeem_code','submit_payment',
      'my_payments','gateway_confirm_payment','kiko_hit','kiko_context','admin_overview','admin_students','admin_set_enrollment',
      'admin_reset_devices','admin_set_disabled','admin_generate_codes','admin_codes','admin_disable_code','admin_save_course','parse_video',
      'admin_save_lesson','admin_set_file','admin_delete_lesson','admin_lessons','admin_courses','admin_payments','admin_review_payment',
      'auth_domain','create_my_profile','admin_set_password','make_admin','set_secret']) loop
    execute format('revoke execute on function %s from public, anon, authenticated, service_role', f.sig);
  end loop;
end $$;

grant execute on function public.jwt_session_id(), public.session_ok(), public.is_admin(), public.catalog(), public.course_view(uuid) to anon, authenticated;
grant execute on function public.is_enrolled(uuid), public.create_my_profile(text, text, text), public.admin_set_password(uuid, text) to authenticated;
grant execute on function public.can_read_lesson_file(text), public.register_session(text, text), public.me(), public.set_prefs(text, text),
  public.lesson_view(uuid), public.my_dashboard(), public.lesson_video(uuid), public.save_progress(uuid, numeric, numeric, numeric, boolean),
  public.lesson_file(uuid), public.complete_reading(uuid), public.redeem_code(text),
  public.submit_payment(uuid, text, text, numeric, text, text), public.my_payments(), public.kiko_hit(), public.kiko_context(uuid, uuid),
  public.admin_overview(), public.admin_students(text), public.admin_set_enrollment(uuid, uuid, boolean), public.admin_reset_devices(uuid),
  public.admin_set_disabled(uuid, boolean), public.admin_generate_codes(uuid, int, text, timestamptz), public.admin_codes(uuid),
  public.admin_disable_code(uuid, boolean), public.admin_save_course(uuid, text, text, text, numeric, int, boolean),
  public.admin_save_lesson(uuid, uuid, text, text, int, boolean, text), public.admin_set_file(uuid, text), public.admin_delete_lesson(uuid),
  public.admin_lessons(uuid), public.admin_courses(), public.admin_payments(text), public.admin_review_payment(uuid, boolean, text) to authenticated;
grant execute on function public.gateway_confirm_payment(uuid, text, text) to service_role;

-- --------------------------------------------------------- private storage
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values
  ('lesson-files', 'lesson-files', false, 52428800, array['application/pdf']),
  ('payment-proofs', 'payment-proofs', false, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists afh_files_read on storage.objects;
create policy afh_files_read on storage.objects for select to authenticated using (bucket_id = 'lesson-files' and public.can_read_lesson_file(name));
drop policy if exists afh_files_add on storage.objects;
create policy afh_files_add on storage.objects for insert to authenticated with check (bucket_id = 'lesson-files' and public.is_admin());
drop policy if exists afh_files_del on storage.objects;
create policy afh_files_del on storage.objects for delete to authenticated using (bucket_id = 'lesson-files' and public.is_admin());
drop policy if exists afh_proofs_add on storage.objects;
create policy afh_proofs_add on storage.objects for insert to authenticated
  with check (bucket_id = 'payment-proofs' and (storage.foldername(name))[1] = auth.uid()::text and public.session_ok());
drop policy if exists afh_proofs_read on storage.objects;
create policy afh_proofs_read on storage.objects for select to authenticated
  using (bucket_id = 'payment-proofs' and (((storage.foldername(name))[1] = auth.uid()::text and public.session_ok()) or public.is_admin()));

-- ---------------------------------------------------------------- content
insert into public.courses (slug, title, title_en, icon, sort) values
  ('cs',   'مهارات الحاسب',       'Computer Skills',        'monitor', 1),
  ('it',   'تكنولوجيا المعلومات', 'Information Technology', 'network', 2),
  ('math', 'الرياضيات',           'Math',                   'sigma',   3),
  ('mgmt', 'الإدارة',             'Management',             'org',     4)
on conflict (slug) do nothing;

notify pgrst, 'reload schema';
