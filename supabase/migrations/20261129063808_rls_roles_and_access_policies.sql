-- Baseline RLS and helper functions, reconstructed from the active database.
-- The following hardening migration moves authorization helpers into private schema.
alter table public.academic_years enable row level security;

alter table public.account_roles enable row level security;

alter table public.accounts enable row level security;

alter table public.appeal_actions enable row level security;

alter table public.appeals enable row level security;

alter table public.audit_logs enable row level security;

alter table public.classes enable row level security;

alter table public.course_sections enable row level security;

alter table public.enrollments enable row level security;

alter table public.faculties enable row level security;

alter table public.final_results enable row level security;

alter table public.grade_components enable row level security;

alter table public.grade_history enable row level security;

alter table public.grade_records enable row level security;

alter table public.homeroom_assignments enable row level security;

alter table public.semesters enable row level security;

alter table public.students enable row level security;

alter table public.subjects enable row level security;

alter table public.teachers enable row level security;

alter table public.teaching_assignments enable row level security;

CREATE OR REPLACE FUNCTION public.current_teacher_id()
 RETURNS uuid
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  select a.teacher_id from public.accounts a
  where a.user_id = auth.uid() and a.is_active
  limit 1;
$function$
;

CREATE OR REPLACE FUNCTION public.has_role(p_role app_role)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  select exists (
    select 1 from public.accounts a
    join public.account_roles r on r.user_id = a.user_id
    where a.user_id = auth.uid() and a.is_active and r.role = p_role
  );
$function$
;

CREATE OR REPLACE FUNCTION public.is_admin()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$ select public.has_role('ADMIN'::public.app_role); $function$
;

CREATE OR REPLACE FUNCTION public.manages_class(p_class uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  select exists (
    select 1 from public.homeroom_assignments ha
    where ha.class_id = p_class
      and ha.teacher_id = public.current_teacher_id()
      and current_date >= ha.starts_on
      and (ha.ends_on is null or current_date <= ha.ends_on)
  );
$function$
;

CREATE OR REPLACE FUNCTION public.teaches_section(p_section uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  select exists (
    select 1 from public.teaching_assignments ta
    where ta.course_section_id = p_section
      and ta.teacher_id = public.current_teacher_id()
  );
$function$
;

create policy academic_years_admin_delete on public.academic_years as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy academic_years_admin_insert on public.academic_years as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy academic_years_admin_update on public.academic_years as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy account_roles_admin_delete on public.account_roles as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy account_roles_admin_insert on public.account_roles as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy account_roles_admin_update on public.account_roles as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy accounts_admin_delete on public.accounts as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy accounts_admin_insert on public.accounts as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy accounts_admin_update on public.accounts as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy accounts_self_or_admin_read on public.accounts as PERMISSIVE for select to authenticated using ((public.is_admin() OR (user_id = ( SELECT auth.uid() AS uid))));

create policy appeal_actions_insert on public.appeal_actions as PERMISSIVE for insert to authenticated with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM (appeals a
     JOIN enrollments e ON ((e.id = a.enrollment_id)))
  WHERE ((a.id = appeal_actions.appeal_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM (appeals a
     JOIN students s ON ((s.id = a.student_id)))
  WHERE ((a.id = appeal_actions.appeal_id) AND public.manages_class(s.class_id))))));

create policy appeal_actions_read on public.appeal_actions as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM (appeals a
     JOIN enrollments e ON ((e.id = a.enrollment_id)))
  WHERE ((a.id = appeal_actions.appeal_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM appeals a
  WHERE ((a.id = appeal_actions.appeal_id) AND public.manages_class(( SELECT s.class_id
           FROM students s
          WHERE (s.id = a.student_id))))))));

create policy appeals_admin_update on public.appeals as PERMISSIVE for update to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = appeals.enrollment_id) AND public.teaches_section(e.course_section_id)))))) with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = appeals.enrollment_id) AND public.teaches_section(e.course_section_id))))));

create policy appeals_insert on public.appeals as PERMISSIVE for insert to authenticated with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM students s
  WHERE ((s.id = appeals.student_id) AND public.manages_class(s.class_id))))));

create policy appeals_read on public.appeals as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = appeals.enrollment_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM students s
  WHERE ((s.id = appeals.student_id) AND public.manages_class(s.class_id))))));

create policy audit_admin_read on public.audit_logs as PERMISSIVE for select to authenticated using (public.is_admin());

create policy classes_admin_delete on public.classes as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy classes_admin_insert on public.classes as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy classes_admin_update on public.classes as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy classes_read on public.classes as PERMISSIVE for select to authenticated using ((public.is_admin() OR public.manages_class(id)));

create policy components_read on public.grade_components as PERMISSIVE for select to authenticated using ((public.is_admin() OR public.teaches_section(course_section_id)));

create policy course_sections_admin_delete on public.course_sections as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy course_sections_admin_insert on public.course_sections as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy course_sections_admin_update on public.course_sections as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy enrollments_admin_delete on public.enrollments as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy enrollments_admin_insert on public.enrollments as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy enrollments_admin_update on public.enrollments as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy enrollments_read on public.enrollments as PERMISSIVE for select to authenticated using ((public.is_admin() OR public.teaches_section(course_section_id) OR (EXISTS ( SELECT 1
   FROM students s
  WHERE ((s.id = enrollments.student_id) AND public.manages_class(s.class_id))))));

create policy faculties_admin_delete on public.faculties as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy faculties_admin_insert on public.faculties as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy faculties_admin_update on public.faculties as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy faculties_read on public.faculties as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM teachers t
  WHERE ((t.id = public.current_teacher_id()) AND (t.faculty_id = faculties.id))))));

create policy final_insert on public.final_results as PERMISSIVE for insert to authenticated with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = final_results.enrollment_id) AND public.teaches_section(e.course_section_id))))));

create policy final_read on public.final_results as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = final_results.enrollment_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM (enrollments e
     JOIN students s ON ((s.id = e.student_id)))
  WHERE ((e.id = final_results.enrollment_id) AND public.manages_class(s.class_id))))));

create policy final_update on public.final_results as PERMISSIVE for update to authenticated using ((public.is_admin() OR ((status = 'DRAFT'::grade_status) AND (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = final_results.enrollment_id) AND public.teaches_section(e.course_section_id))))))) with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = final_results.enrollment_id) AND public.teaches_section(e.course_section_id))))));

create policy grade_components_admin_delete on public.grade_components as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy grade_components_admin_insert on public.grade_components as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy grade_components_admin_update on public.grade_components as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy grades_insert on public.grade_records as PERMISSIVE for insert to authenticated with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = grade_records.enrollment_id) AND public.teaches_section(e.course_section_id) AND (NOT (EXISTS ( SELECT 1
           FROM final_results f
          WHERE ((f.enrollment_id = e.id) AND (f.status = 'FINALIZED'::grade_status))))))))));

create policy grades_read on public.grade_records as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = grade_records.enrollment_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM (enrollments e
     JOIN students s ON ((s.id = e.student_id)))
  WHERE ((e.id = grade_records.enrollment_id) AND public.manages_class(s.class_id))))));

create policy grades_update on public.grade_records as PERMISSIVE for update to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = grade_records.enrollment_id) AND public.teaches_section(e.course_section_id) AND (NOT (EXISTS ( SELECT 1
           FROM final_results f
          WHERE ((f.enrollment_id = e.id) AND (f.status = 'FINALIZED'::grade_status)))))))))) with check ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = grade_records.enrollment_id) AND public.teaches_section(e.course_section_id) AND (NOT (EXISTS ( SELECT 1
           FROM final_results f
          WHERE ((f.enrollment_id = e.id) AND (f.status = 'FINALIZED'::grade_status))))))))));

create policy history_read on public.grade_history as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM enrollments e
  WHERE ((e.id = grade_history.enrollment_id) AND public.teaches_section(e.course_section_id)))) OR (EXISTS ( SELECT 1
   FROM (enrollments e
     JOIN students s ON ((s.id = e.student_id)))
  WHERE ((e.id = grade_history.enrollment_id) AND public.manages_class(s.class_id))))));

create policy homeroom_assignments_admin_delete on public.homeroom_assignments as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy homeroom_assignments_admin_insert on public.homeroom_assignments as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy homeroom_assignments_admin_update on public.homeroom_assignments as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy homeroom_read on public.homeroom_assignments as PERMISSIVE for select to authenticated using ((public.is_admin() OR (teacher_id = public.current_teacher_id())));

create policy roles_self_or_admin_read on public.account_roles as PERMISSIVE for select to authenticated using ((public.is_admin() OR (user_id = ( SELECT auth.uid() AS uid))));

create policy sections_read on public.course_sections as PERMISSIVE for select to authenticated using ((public.is_admin() OR public.teaches_section(id)));

create policy semesters_admin_delete on public.semesters as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy semesters_admin_insert on public.semesters as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy semesters_admin_update on public.semesters as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy semesters_read on public.semesters as PERMISSIVE for select to authenticated using (true);

create policy students_admin_delete on public.students as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy students_admin_insert on public.students as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy students_read on public.students as PERMISSIVE for select to authenticated using ((public.is_admin() OR public.manages_class(class_id) OR (EXISTS ( SELECT 1
   FROM (enrollments e
     JOIN course_sections cs ON ((cs.id = e.course_section_id)))
  WHERE ((e.student_id = students.id) AND public.teaches_section(cs.id))))));

create policy students_scoped_update on public.students as PERMISSIVE for update to authenticated using ((public.is_admin() OR public.manages_class(class_id))) with check ((public.is_admin() OR public.manages_class(class_id)));

create policy subjects_admin_delete on public.subjects as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy subjects_admin_insert on public.subjects as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy subjects_admin_update on public.subjects as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy subjects_read on public.subjects as PERMISSIVE for select to authenticated using ((public.is_admin() OR (EXISTS ( SELECT 1
   FROM course_sections cs
  WHERE ((cs.subject_id = subjects.id) AND public.teaches_section(cs.id))))));

create policy teachers_admin_delete on public.teachers as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy teachers_admin_insert on public.teachers as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy teachers_admin_update on public.teachers as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy teachers_read on public.teachers as PERMISSIVE for select to authenticated using ((public.is_admin() OR (id = public.current_teacher_id()) OR (faculty_id IN ( SELECT t.faculty_id
   FROM teachers t
  WHERE (t.id = public.current_teacher_id())))));

create policy teaching_assignments_admin_delete on public.teaching_assignments as PERMISSIVE for delete to authenticated using (public.is_admin());

create policy teaching_assignments_admin_insert on public.teaching_assignments as PERMISSIVE for insert to authenticated with check (public.is_admin());

create policy teaching_assignments_admin_update on public.teaching_assignments as PERMISSIVE for update to authenticated using (public.is_admin()) with check (public.is_admin());

create policy teaching_read on public.teaching_assignments as PERMISSIVE for select to authenticated using ((public.is_admin() OR (teacher_id = public.current_teacher_id())));

create policy years_read on public.academic_years as PERMISSIVE for select to authenticated using (true);

grant select, insert, update, delete on all tables in schema public to authenticated;
grant usage, select on all sequences in schema public to authenticated;
