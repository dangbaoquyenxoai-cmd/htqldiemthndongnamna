-- Final security and grade-workflow hardening for the academic grade system.
-- Baseline tables/enums are established by initial_academic_schema and rls_roles_and_access_policies.
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create or replace function private.current_teacher_id() returns uuid
language sql stable security definer set search_path=pg_catalog,public,auth
as $$ select a.teacher_id from public.accounts a where a.user_id=auth.uid() and a.is_active limit 1 $$;
create or replace function private.has_role(p_role public.app_role) returns boolean
language sql stable security definer set search_path=pg_catalog,public,auth
as $$ select exists(select 1 from public.accounts a join public.account_roles r on r.user_id=a.user_id where a.user_id=auth.uid() and a.is_active and r.role=p_role) $$;
create or replace function private.is_admin() returns boolean
language sql stable security definer set search_path=pg_catalog,public,auth
as $$ select private.has_role('ADMIN'::public.app_role) $$;
create or replace function private.manages_class(p_class uuid) returns boolean
language sql stable security definer set search_path=pg_catalog,public,auth
as $$ select exists(select 1 from public.homeroom_assignments ha where ha.class_id=p_class and ha.teacher_id=private.current_teacher_id() and current_date>=ha.starts_on and (ha.ends_on is null or current_date<=ha.ends_on)) $$;
create or replace function private.teaches_section(p_section uuid) returns boolean
language sql stable security definer set search_path=pg_catalog,public,auth
as $$ select exists(select 1 from public.teaching_assignments ta where ta.course_section_id=p_section and ta.teacher_id=private.current_teacher_id()) $$;
grant execute on all functions in schema private to authenticated;

-- Move authorization helper calls out of the exposed public API schema.
do $$
declare p record; q text; w text; roles text; pt text;
begin
 for p in select * from pg_policies where schemaname='public' loop
  q:=replace(replace(replace(replace(replace(coalesce(p.qual,''),'public.is_admin()','private.is_admin()'),'is_admin()','private.is_admin()'),'has_role(','private.has_role('),'current_teacher_id()','private.current_teacher_id()'),'manages_class(','private.manages_class(');
  q:=replace(q,'teaches_section(','private.teaches_section(');
  w:=replace(replace(replace(replace(replace(coalesce(p.with_check,''),'public.is_admin()','private.is_admin()'),'is_admin()','private.is_admin()'),'has_role(','private.has_role('),'current_teacher_id()','private.current_teacher_id()'),'manages_class(','private.manages_class(');
  w:=replace(w,'teaches_section(','private.teaches_section(');
  q:=replace(q,'private.private.','private.'); w:=replace(w,'private.private.','private.');
  select string_agg(quote_ident(x),', ') into roles from unnest(p.roles) x;
  execute format('drop policy %I on public.%I',p.policyname,p.tablename);
  pt:=case when p.permissive='PERMISSIVE' then 'PERMISSIVE' else 'RESTRICTIVE' end;
  if p.cmd='ALL' then execute format('create policy %I on public.%I as %s for all to %s using (%s) with check (%s)',p.policyname,p.tablename,pt,roles,q,w);
  elsif p.cmd='SELECT' then execute format('create policy %I on public.%I as %s for select to %s using (%s)',p.policyname,p.tablename,pt,roles,q);
  elsif p.cmd='INSERT' then execute format('create policy %I on public.%I as %s for insert to %s with check (%s)',p.policyname,p.tablename,pt,roles,w);
  elsif p.cmd='UPDATE' then execute format('create policy %I on public.%I as %s for update to %s using (%s) with check (%s)',p.policyname,p.tablename,pt,roles,q,w);
  elsif p.cmd='DELETE' then execute format('create policy %I on public.%I as %s for delete to %s using (%s)',p.policyname,p.tablename,pt,roles,q);
  end if;
 end loop;
end $$;
revoke all on function public.current_teacher_id() from public,anon,authenticated;
revoke all on function public.has_role(public.app_role) from public,anon,authenticated;
revoke all on function public.is_admin() from public,anon,authenticated;
revoke all on function public.manages_class(uuid) from public,anon,authenticated;
revoke all on function public.teaches_section(uuid) from public,anon,authenticated;

create table if not exists public.grade_unlocks(
 id uuid primary key default gen_random_uuid(),
 enrollment_id uuid not null references public.enrollments(id),
 reason text not null check(length(trim(reason))>=10),
 created_by uuid not null references auth.users(id),
 created_at timestamptz not null default now(),
 consumed_at timestamptz,
 consumed_by uuid references auth.users(id)
);
alter table public.grade_unlocks enable row level security;
drop policy if exists grade_unlocks_admin_read on public.grade_unlocks;
create policy grade_unlocks_admin_read on public.grade_unlocks for select to authenticated using(private.is_admin());
create index if not exists idx_grade_unlocks_enrollment on public.grade_unlocks(enrollment_id);
create index if not exists idx_grade_unlocks_created_by on public.grade_unlocks(created_by);
create index if not exists idx_grade_unlocks_consumed_by on public.grade_unlocks(consumed_by);

create table if not exists private.bootstrap_config(id boolean primary key default true check(id),token_hash text not null,created_at timestamptz not null default now());
revoke all on private.bootstrap_config from public,anon,authenticated;
create or replace function private.bootstrap_first_admin(p_token text,p_display_name text)
returns void language plpgsql security definer set search_path=pg_catalog,public,private,auth,extensions
as $$
declare v_uid uuid:=auth.uid();
begin
 if v_uid is null then raise exception 'Bạn cần đăng nhập trước.'; end if;
 if exists(select 1 from public.account_roles where role='ADMIN'::public.app_role) then raise exception 'Quản trị viên đã được thiết lập.'; end if;
 if not exists(select 1 from private.bootstrap_config where id=true and token_hash=encode(extensions.digest(coalesce(p_token,''),'sha256'),'hex')) then raise exception 'Mã khởi tạo không hợp lệ.'; end if;
 insert into public.accounts(user_id,display_name,is_active) values(v_uid,coalesce(nullif(trim(p_display_name),''),'Quản trị viên'),true)
 on conflict(user_id) do update set display_name=excluded.display_name,is_active=true;
 insert into public.account_roles(user_id,role) values(v_uid,'ADMIN'::public.app_role) on conflict do nothing;
 delete from private.bootstrap_config where id=true;
end $$;
revoke all on function private.bootstrap_first_admin(text,text) from public,anon;
grant execute on function private.bootstrap_first_admin(text,text) to authenticated;
create or replace function public.bootstrap_first_admin(p_token text,p_display_name text)
returns void language sql security invoker set search_path=pg_catalog,public,private
as $$ select private.bootstrap_first_admin(p_token,p_display_name) $$;
revoke all on function public.bootstrap_first_admin(text,text) from public,anon;
grant execute on function public.bootstrap_first_admin(text,text) to authenticated;

create or replace function private.unlock_final_result(p_enrollment_id uuid,p_reason text)
returns void language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$
begin
 if auth.uid() is null or not private.is_admin() then raise exception 'Chỉ Admin được mở khóa điểm.'; end if;
 if length(trim(coalesce(p_reason,'')))<10 then raise exception 'Lý do mở khóa tối thiểu 10 ký tự.'; end if;
 if not exists(select 1 from public.final_results where enrollment_id=p_enrollment_id and status='FINALIZED'::public.grade_status) then raise exception 'Kết quả chưa chốt hoặc không tồn tại.'; end if;
 insert into public.grade_unlocks(enrollment_id,reason,created_by) values(p_enrollment_id,trim(p_reason),auth.uid());
 update public.final_results set status='DRAFT'::public.grade_status,finalized_by=null,finalized_at=null,updated_at=now() where enrollment_id=p_enrollment_id;
end $$;
revoke all on function private.unlock_final_result(uuid,text) from public,anon;
grant execute on function private.unlock_final_result(uuid,text) to authenticated;
create or replace function public.unlock_final_result(p_enrollment_id uuid,p_reason text)
returns void language sql security invoker set search_path=pg_catalog,public,private
as $$ select private.unlock_final_result(p_enrollment_id,p_reason) $$;
revoke all on function public.unlock_final_result(uuid,text) from public,anon;
grant execute on function public.unlock_final_result(uuid,text) to authenticated;

create or replace function private.guard_grade_record() returns trigger
language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$
declare v_enrollment uuid; v_section uuid; v_status public.grade_status;
begin
 v_enrollment:=case when tg_op='DELETE' then old.enrollment_id else new.enrollment_id end;
 select e.course_section_id into v_section from public.enrollments e where e.id=v_enrollment;
 select f.status into v_status from public.final_results f where f.enrollment_id=v_enrollment;
 if v_status='FINALIZED'::public.grade_status then raise exception 'Điểm đã chốt. Admin phải mở khóa trước khi chỉnh sửa.'; end if;
 if tg_op<>'DELETE' then
  if not exists(select 1 from public.grade_components gc where gc.id=new.grade_component_id and gc.course_section_id=v_section) then raise exception 'Cột điểm không thuộc lớp học phần của sinh viên.'; end if;
  new.updated_at:=now();
 end if;
 if tg_op='DELETE' then return old; end if; return new;
end $$;
drop trigger if exists trg_guard_grade_record on public.grade_records;
create trigger trg_guard_grade_record before insert or update or delete on public.grade_records for each row execute function private.guard_grade_record();

create or replace function private.validate_finalization() returns trigger
language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$
declare v_section uuid; v_weight numeric; v_count integer; v_missing integer;
begin
 if tg_op='UPDATE' and old.enrollment_id is distinct from new.enrollment_id then raise exception 'Không được chuyển kết quả sang ghi danh khác.'; end if;
 if tg_op='UPDATE' and old.status='FINALIZED'::public.grade_status and new.status='DRAFT'::public.grade_status
  and not exists(select 1 from public.grade_unlocks u where u.enrollment_id=old.enrollment_id and u.consumed_at is null and u.created_by=auth.uid()) then
  raise exception 'Chỉ được mở khóa thông qua quy trình Admin có ghi lý do.';
 end if;
 if tg_op='UPDATE' and old.status='FINALIZED'::public.grade_status and new.status='FINALIZED'::public.grade_status
  and (old.final_score is distinct from new.final_score or old.finalized_by is distinct from new.finalized_by or old.finalized_at is distinct from new.finalized_at) then
  raise exception 'Kết quả đã chốt. Admin phải mở khóa trước khi chỉnh sửa.';
 end if;
 if new.status='FINALIZED'::public.grade_status and (tg_op='INSERT' or old.status is distinct from new.status) then
  select e.course_section_id into v_section from public.enrollments e where e.id=new.enrollment_id;
  select coalesce(sum(weight),0),count(*) into v_weight,v_count from public.grade_components where course_section_id=v_section;
  if v_count=0 or v_weight<>100 then raise exception 'Tổng tỷ trọng các cột điểm phải bằng 100%% trước khi chốt.'; end if;
  select count(*) into v_missing from public.grade_components gc where gc.course_section_id=v_section and not exists(select 1 from public.grade_records gr where gr.enrollment_id=new.enrollment_id and gr.grade_component_id=gc.id);
  if v_missing>0 then raise exception 'Chưa nhập đủ điểm thành phần cho người học.'; end if;
  new.finalized_by:=auth.uid();new.finalized_at:=now();
  update public.grade_unlocks set consumed_at=now(),consumed_by=auth.uid() where enrollment_id=new.enrollment_id and consumed_at is null;
 end if;
 new.updated_at:=now();return new;
end $$;
drop trigger if exists trg_validate_finalization on public.final_results;
create trigger trg_validate_finalization before insert or update on public.final_results for each row execute function private.validate_finalization();

create or replace function private.guard_grade_component() returns trigger
language plpgsql security definer set search_path=pg_catalog,public
as $$
begin
 if exists(select 1 from public.enrollments e join public.final_results f on f.enrollment_id=e.id where e.course_section_id=coalesce(new.course_section_id,old.course_section_id) and f.status='FINALIZED'::public.grade_status) then raise exception 'Không thể thay đổi tỷ trọng/cột điểm khi đã có kết quả chốt.'; end if;
 if tg_op='DELETE' then return old; end if;return new;
end $$;
drop trigger if exists trg_guard_grade_component on public.grade_components;
create trigger trg_guard_grade_component before insert or update or delete on public.grade_components for each row execute function private.guard_grade_component();

create or replace function private.capture_grade_history() returns trigger
language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$
begin
 if tg_op='INSERT' then insert into public.grade_history(enrollment_id,grade_component_id,old_score,new_score,action,actor_id) values(new.enrollment_id,new.grade_component_id,null,new.score,'INSERT',auth.uid());return new;
 elsif tg_op='UPDATE' then if old.score is distinct from new.score then insert into public.grade_history(enrollment_id,grade_component_id,old_score,new_score,action,actor_id) values(new.enrollment_id,new.grade_component_id,old.score,new.score,'UPDATE',auth.uid());end if;return new;
 else insert into public.grade_history(enrollment_id,grade_component_id,old_score,new_score,action,actor_id) values(old.enrollment_id,old.grade_component_id,old.score,null,'DELETE',auth.uid());return old;end if;
end $$;
drop trigger if exists trg_capture_grade_history on public.grade_records;
create trigger trg_capture_grade_history after insert or update or delete on public.grade_records for each row execute function private.capture_grade_history();

create or replace function private.audit_row_change() returns trigger
language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$
declare v_row jsonb;v_before jsonb;v_id text;
begin
 v_row:=case when tg_op='DELETE' then to_jsonb(old) else to_jsonb(new) end;
 v_before:=case when tg_op='INSERT' then null else to_jsonb(old) end;
 v_id:=coalesce(v_row->>'id',v_row->>'user_id',v_row->>'enrollment_id');
 insert into public.audit_logs(actor_id,action,table_name,record_id,details) values(auth.uid(),tg_op,tg_table_name,v_id,jsonb_build_object('after_or_current',case when tg_op='DELETE' then null else v_row end,'before',v_before));
 if tg_op='DELETE' then return old; end if;return new;
end $$;
do $$
declare t text;
begin
 foreach t in array array['faculties','classes','teachers','students','academic_years','semesters','homeroom_assignments','subjects','course_sections','teaching_assignments','enrollments','grade_components','grade_records','final_results','appeals','appeal_actions','accounts','account_roles','grade_unlocks'] loop
  execute format('drop trigger if exists trg_audit_%I on public.%I',t,t);
  execute format('create trigger trg_audit_%I after insert or update or delete on public.%I for each row execute function private.audit_row_change()',t,t);
 end loop;
end $$;

-- Remove broad ALL policies that overlap read policies; retain explicit admin writes.
do $
declare t text;
begin
 for t in select distinct tablename from pg_policies where schemaname='public' and (policyname like '%_admin_write' or policyname like '%_admin_insert' or policyname like '%_admin_update' or policyname like '%_admin_delete') loop
  execute format('drop policy if exists %I on public.%I',t||'_admin_write',t);
  execute format('drop policy if exists %I on public.%I',t||'_admin_insert',t);
  execute format('drop policy if exists %I on public.%I',t||'_admin_update',t);
  execute format('drop policy if exists %I on public.%I',t||'_admin_delete',t);
  execute format('create policy %I on public.%I for insert to authenticated with check(private.is_admin())',t||'_admin_insert',t);
  execute format('create policy %I on public.%I for update to authenticated using(private.is_admin()) with check(private.is_admin())',t||'_admin_update',t);
  execute format('create policy %I on public.%I for delete to authenticated using(private.is_admin())',t||'_admin_delete',t);
 end loop;
end $;
drop policy if exists students_homeroom_update on public.students;
drop policy if exists students_admin_update on public.students;
drop policy if exists students_scoped_update on public.students;
create policy students_scoped_update on public.students for update to authenticated using(private.is_admin() or private.manages_class(class_id)) with check(private.is_admin() or private.manages_class(class_id));

drop policy if exists accounts_self_or_admin_read on public.accounts;
create policy accounts_self_or_admin_read on public.accounts for select to authenticated using(private.is_admin() or user_id=(select auth.uid()));
drop policy if exists roles_self_or_admin_read on public.account_roles;
create policy roles_self_or_admin_read on public.account_roles for select to authenticated using(private.is_admin() or user_id=(select auth.uid()));

drop policy if exists grades_insert on public.grade_records;
create policy grades_insert on public.grade_records for insert to authenticated with check(private.is_admin() or exists(select 1 from public.enrollments e where e.id=grade_records.enrollment_id and private.teaches_section(e.course_section_id) and not exists(select 1 from public.final_results f where f.enrollment_id=e.id and f.status='FINALIZED'::public.grade_status)));
drop policy if exists grades_update on public.grade_records;
create policy grades_update on public.grade_records for update to authenticated using(private.is_admin() or exists(select 1 from public.enrollments e where e.id=grade_records.enrollment_id and private.teaches_section(e.course_section_id) and not exists(select 1 from public.final_results f where f.enrollment_id=e.id and f.status='FINALIZED'::public.grade_status))) with check(private.is_admin() or exists(select 1 from public.enrollments e where e.id=grade_records.enrollment_id and private.teaches_section(e.course_section_id) and not exists(select 1 from public.final_results f where f.enrollment_id=e.id and f.status='FINALIZED'::public.grade_status)));

drop policy if exists appeals_insert on public.appeals;
create policy appeals_insert on public.appeals for insert to authenticated with check(private.is_admin() or exists(select 1 from public.students s where s.id=student_id and private.manages_class(s.class_id)));
drop policy if exists appeal_actions_insert on public.appeal_actions;
create policy appeal_actions_insert on public.appeal_actions for insert to authenticated with check(private.is_admin() or exists(select 1 from public.appeals a join public.enrollments e on e.id=a.enrollment_id where a.id=appeal_id and private.teaches_section(e.course_section_id)) or exists(select 1 from public.appeals a join public.students s on s.id=a.student_id where a.id=appeal_id and private.manages_class(s.class_id)));

drop policy if exists sections_read on public.course_sections;
create policy sections_read on public.course_sections for select to authenticated using (
 private.is_admin() or private.teaches_section(id) or exists(
  select 1 from public.enrollments e join public.students s on s.id=e.student_id
  where e.course_section_id=course_sections.id and private.manages_class(s.class_id)
 )
);
drop policy if exists components_read on public.grade_components;
create policy components_read on public.grade_components for select to authenticated using (
 private.is_admin() or private.teaches_section(course_section_id) or exists(
  select 1 from public.enrollments e join public.students s on s.id=e.student_id
  where e.course_section_id=grade_components.course_section_id and private.manages_class(s.class_id)
 )
);
drop policy if exists subjects_read on public.subjects;
create policy subjects_read on public.subjects for select to authenticated using (
 private.is_admin()
 or faculty_id in (select t.faculty_id from public.teachers t where t.id=private.current_teacher_id())
 or exists(select 1 from public.course_sections cs where cs.subject_id=subjects.id and private.teaches_section(cs.id))
);

create index if not exists idx_appeal_actions_appeal on public.appeal_actions(appeal_id);
create index if not exists idx_appeal_actions_actor on public.appeal_actions(actor_id);
create index if not exists idx_appeals_enrollment on public.appeals(enrollment_id);
create index if not exists idx_appeals_student on public.appeals(student_id);
create index if not exists idx_audit_logs_actor on public.audit_logs(actor_id);
create index if not exists idx_classes_faculty on public.classes(faculty_id);
create index if not exists idx_course_sections_subject on public.course_sections(subject_id);
create index if not exists idx_final_results_finalized_by on public.final_results(finalized_by);
create index if not exists idx_grade_history_actor on public.grade_history(actor_id);
create index if not exists idx_grade_history_component on public.grade_history(grade_component_id);
create index if not exists idx_grade_records_entered_by on public.grade_records(entered_by);
create index if not exists idx_grade_records_component on public.grade_records(grade_component_id);
create index if not exists idx_homeroom_year on public.homeroom_assignments(academic_year_id);
create index if not exists idx_homeroom_assigned_by on public.homeroom_assignments(assigned_by);
create index if not exists idx_subjects_faculty on public.subjects(faculty_id);
create index if not exists idx_teachers_faculty on public.teachers(faculty_id);
create index if not exists idx_teaching_assigned_by on public.teaching_assignments(assigned_by);
