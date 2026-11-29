-- Reconstructed baseline schema snapshot from the active Supabase database.
-- Apply before 20261129063808_rls_roles_and_access_policies.sql.
create type public.app_role as enum ('ADMIN', 'GV_CN', 'GV_GD');

create type public.appeal_status as enum ('SUBMITTED', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'CLOSED');

create type public.grade_status as enum ('DRAFT', 'FINALIZED');

create table public.academic_years (id uuid not null default gen_random_uuid(),
  code text not null,
  starts_on date not null,
  ends_on date not null);

create table public.account_roles (user_id uuid not null,
  role app_role not null);

create table public.accounts (user_id uuid not null,
  teacher_id uuid,
  display_name text not null,
  is_active boolean not null default true,
  created_at timestamp with time zone not null default now());

create table public.appeal_actions (id uuid not null default gen_random_uuid(),
  appeal_id uuid not null,
  action text not null,
  note text,
  actor_id uuid,
  created_at timestamp with time zone not null default now());

create table public.appeals (id uuid not null default gen_random_uuid(),
  enrollment_id uuid not null,
  student_id uuid not null,
  reason text not null,
  evidence_url text,
  status appeal_status not null default 'SUBMITTED'::appeal_status,
  submitted_at timestamp with time zone not null default now(),
  resolved_at timestamp with time zone);

create table public.audit_logs (id bigint generated always as identity not null,
  actor_id uuid,
  action text not null,
  table_name text not null,
  record_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamp with time zone not null default now());

create table public.classes (id uuid not null default gen_random_uuid(),
  faculty_id uuid not null,
  code text not null,
  name text not null,
  cohort_year smallint,
  is_active boolean not null default true,
  created_at timestamp with time zone not null default now());

create table public.course_sections (id uuid not null default gen_random_uuid(),
  subject_id uuid not null,
  semester_id uuid not null,
  section_code text not null,
  capacity integer,
  status text not null default 'OPEN'::text);

create table public.enrollments (id uuid not null default gen_random_uuid(),
  course_section_id uuid not null,
  student_id uuid not null,
  enrolled_at timestamp with time zone not null default now(),
  status text not null default 'ENROLLED'::text);

create table public.faculties (id uuid not null default gen_random_uuid(),
  code text not null,
  name text not null,
  created_at timestamp with time zone not null default now());

create table public.final_results (id uuid not null default gen_random_uuid(),
  enrollment_id uuid not null,
  final_score numeric(5,2),
  status grade_status not null default 'DRAFT'::grade_status,
  finalized_by uuid,
  finalized_at timestamp with time zone,
  updated_at timestamp with time zone not null default now());

create table public.grade_components (id uuid not null default gen_random_uuid(),
  course_section_id uuid not null,
  name text not null,
  weight numeric(5,2) not null,
  max_score numeric(5,2) not null default 10,
  sort_order integer not null default 0);

create table public.grade_history (id uuid not null default gen_random_uuid(),
  enrollment_id uuid not null,
  grade_component_id uuid,
  old_score numeric(5,2),
  new_score numeric(5,2),
  action text not null,
  reason text,
  actor_id uuid,
  created_at timestamp with time zone not null default now());

create table public.grade_records (id uuid not null default gen_random_uuid(),
  enrollment_id uuid not null,
  grade_component_id uuid not null,
  score numeric(5,2) not null,
  entered_by uuid,
  updated_at timestamp with time zone not null default now());

create table public.grade_unlocks (id uuid not null default gen_random_uuid(),
  enrollment_id uuid not null,
  reason text not null,
  created_by uuid not null,
  created_at timestamp with time zone not null default now(),
  consumed_at timestamp with time zone,
  consumed_by uuid);

create table public.homeroom_assignments (id uuid not null default gen_random_uuid(),
  class_id uuid not null,
  teacher_id uuid not null,
  academic_year_id uuid not null,
  assigned_by uuid,
  starts_on date not null,
  ends_on date,
  created_at timestamp with time zone not null default now());

create table public.semesters (id uuid not null default gen_random_uuid(),
  academic_year_id uuid not null,
  code text not null,
  name text not null,
  starts_on date not null,
  ends_on date not null);

create table public.students (id uuid not null default gen_random_uuid(),
  class_id uuid not null,
  student_code text not null,
  full_name text not null,
  date_of_birth date,
  email text,
  status text not null default 'ACTIVE'::text,
  created_at timestamp with time zone not null default now());

create table public.subjects (id uuid not null default gen_random_uuid(),
  faculty_id uuid not null,
  subject_code text not null,
  name text not null,
  credits smallint not null,
  is_active boolean not null default true);

create table public.teachers (id uuid not null default gen_random_uuid(),
  faculty_id uuid not null,
  teacher_code text not null,
  full_name text not null,
  email text,
  phone text,
  is_active boolean not null default true,
  created_at timestamp with time zone not null default now());

create table public.teaching_assignments (id uuid not null default gen_random_uuid(),
  course_section_id uuid not null,
  teacher_id uuid not null,
  assigned_by uuid,
  created_at timestamp with time zone not null default now());

alter table public.academic_years add constraint academic_years_check CHECK ((ends_on > starts_on));

alter table public.academic_years add constraint academic_years_code_key UNIQUE (code);

alter table public.academic_years add constraint academic_years_pkey PRIMARY KEY (id);

alter table public.account_roles add constraint account_roles_pkey PRIMARY KEY (user_id, role);

alter table public.account_roles add constraint account_roles_user_id_fkey FOREIGN KEY (user_id) REFERENCES accounts(user_id) ON DELETE CASCADE;

alter table public.accounts add constraint accounts_pkey PRIMARY KEY (user_id);

alter table public.accounts add constraint accounts_teacher_id_fkey FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE SET NULL;

alter table public.accounts add constraint accounts_teacher_id_key UNIQUE (teacher_id);

alter table public.accounts add constraint accounts_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE;

alter table public.appeal_actions add constraint appeal_actions_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.appeal_actions add constraint appeal_actions_appeal_id_fkey FOREIGN KEY (appeal_id) REFERENCES appeals(id) ON DELETE CASCADE;

alter table public.appeal_actions add constraint appeal_actions_pkey PRIMARY KEY (id);

alter table public.appeals add constraint appeals_check CHECK ((((status = ANY (ARRAY['APPROVED'::appeal_status, 'REJECTED'::appeal_status, 'CLOSED'::appeal_status])) AND (resolved_at IS NOT NULL)) OR (status = ANY (ARRAY['SUBMITTED'::appeal_status, 'UNDER_REVIEW'::appeal_status]))));

alter table public.appeals add constraint appeals_enrollment_id_fkey FOREIGN KEY (enrollment_id) REFERENCES enrollments(id) ON DELETE RESTRICT;

alter table public.appeals add constraint appeals_pkey PRIMARY KEY (id);

alter table public.appeals add constraint appeals_reason_check CHECK ((length(TRIM(BOTH FROM reason)) >= 10));

alter table public.appeals add constraint appeals_student_id_fkey FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE RESTRICT;

alter table public.audit_logs add constraint audit_logs_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.audit_logs add constraint audit_logs_pkey PRIMARY KEY (id);

alter table public.classes add constraint classes_code_key UNIQUE (code);

alter table public.classes add constraint classes_cohort_year_check CHECK (((cohort_year >= 2000) AND (cohort_year <= 2200)));

alter table public.classes add constraint classes_faculty_id_fkey FOREIGN KEY (faculty_id) REFERENCES faculties(id) ON DELETE RESTRICT;

alter table public.classes add constraint classes_pkey PRIMARY KEY (id);

alter table public.course_sections add constraint course_sections_capacity_check CHECK (((capacity IS NULL) OR (capacity > 0)));

alter table public.course_sections add constraint course_sections_pkey PRIMARY KEY (id);

alter table public.course_sections add constraint course_sections_semester_id_fkey FOREIGN KEY (semester_id) REFERENCES semesters(id) ON DELETE RESTRICT;

alter table public.course_sections add constraint course_sections_semester_id_section_code_key UNIQUE (semester_id, section_code);

alter table public.course_sections add constraint course_sections_status_check CHECK ((status = ANY (ARRAY['OPEN'::text, 'CLOSED'::text, 'COMPLETED'::text])));

alter table public.course_sections add constraint course_sections_subject_id_fkey FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE RESTRICT;

alter table public.enrollments add constraint enrollments_course_section_id_fkey FOREIGN KEY (course_section_id) REFERENCES course_sections(id) ON DELETE RESTRICT;

alter table public.enrollments add constraint enrollments_course_section_id_student_id_key UNIQUE (course_section_id, student_id);

alter table public.enrollments add constraint enrollments_pkey PRIMARY KEY (id);

alter table public.enrollments add constraint enrollments_status_check CHECK ((status = ANY (ARRAY['ENROLLED'::text, 'DROPPED'::text, 'COMPLETED'::text])));

alter table public.enrollments add constraint enrollments_student_id_fkey FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE RESTRICT;

alter table public.faculties add constraint faculties_code_key UNIQUE (code);

alter table public.faculties add constraint faculties_pkey PRIMARY KEY (id);

alter table public.final_results add constraint final_results_check CHECK ((((status = 'DRAFT'::grade_status) AND (finalized_at IS NULL)) OR ((status = 'FINALIZED'::grade_status) AND (finalized_at IS NOT NULL))));

alter table public.final_results add constraint final_results_enrollment_id_fkey FOREIGN KEY (enrollment_id) REFERENCES enrollments(id) ON DELETE CASCADE;

alter table public.final_results add constraint final_results_enrollment_id_key UNIQUE (enrollment_id);

alter table public.final_results add constraint final_results_final_score_check CHECK (((final_score >= (0)::numeric) AND (final_score <= (10)::numeric)));

alter table public.final_results add constraint final_results_finalized_by_fkey FOREIGN KEY (finalized_by) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.final_results add constraint final_results_pkey PRIMARY KEY (id);

alter table public.grade_components add constraint grade_components_course_section_id_fkey FOREIGN KEY (course_section_id) REFERENCES course_sections(id) ON DELETE CASCADE;

alter table public.grade_components add constraint grade_components_course_section_id_name_key UNIQUE (course_section_id, name);

alter table public.grade_components add constraint grade_components_max_score_check CHECK (((max_score > (0)::numeric) AND (max_score <= (100)::numeric)));

alter table public.grade_components add constraint grade_components_pkey PRIMARY KEY (id);

alter table public.grade_components add constraint grade_components_weight_check CHECK (((weight > (0)::numeric) AND (weight <= (100)::numeric)));

alter table public.grade_history add constraint grade_history_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.grade_history add constraint grade_history_enrollment_id_fkey FOREIGN KEY (enrollment_id) REFERENCES enrollments(id) ON DELETE RESTRICT;

alter table public.grade_history add constraint grade_history_grade_component_id_fkey FOREIGN KEY (grade_component_id) REFERENCES grade_components(id) ON DELETE RESTRICT;

alter table public.grade_history add constraint grade_history_pkey PRIMARY KEY (id);

alter table public.grade_records add constraint grade_records_enrollment_id_fkey FOREIGN KEY (enrollment_id) REFERENCES enrollments(id) ON DELETE CASCADE;

alter table public.grade_records add constraint grade_records_enrollment_id_grade_component_id_key UNIQUE (enrollment_id, grade_component_id);

alter table public.grade_records add constraint grade_records_entered_by_fkey FOREIGN KEY (entered_by) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.grade_records add constraint grade_records_grade_component_id_fkey FOREIGN KEY (grade_component_id) REFERENCES grade_components(id) ON DELETE RESTRICT;

alter table public.grade_records add constraint grade_records_pkey PRIMARY KEY (id);

alter table public.grade_records add constraint grade_records_score_check CHECK (((score >= (0)::numeric) AND (score <= (100)::numeric)));

alter table public.grade_unlocks add constraint grade_unlocks_consumed_by_fkey FOREIGN KEY (consumed_by) REFERENCES auth.users(id);

alter table public.grade_unlocks add constraint grade_unlocks_created_by_fkey FOREIGN KEY (created_by) REFERENCES auth.users(id);

alter table public.grade_unlocks add constraint grade_unlocks_enrollment_id_fkey FOREIGN KEY (enrollment_id) REFERENCES enrollments(id);

alter table public.grade_unlocks add constraint grade_unlocks_pkey PRIMARY KEY (id);

alter table public.grade_unlocks add constraint grade_unlocks_reason_check CHECK ((length(TRIM(BOTH FROM reason)) >= 10));

alter table public.homeroom_assignments add constraint homeroom_assignments_academic_year_id_fkey FOREIGN KEY (academic_year_id) REFERENCES academic_years(id) ON DELETE RESTRICT;

alter table public.homeroom_assignments add constraint homeroom_assignments_assigned_by_fkey FOREIGN KEY (assigned_by) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.homeroom_assignments add constraint homeroom_assignments_check CHECK (((ends_on IS NULL) OR (ends_on >= starts_on)));

alter table public.homeroom_assignments add constraint homeroom_assignments_class_id_academic_year_id_starts_on_key UNIQUE (class_id, academic_year_id, starts_on);

alter table public.homeroom_assignments add constraint homeroom_assignments_class_id_fkey FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE RESTRICT;

alter table public.homeroom_assignments add constraint homeroom_assignments_pkey PRIMARY KEY (id);

alter table public.homeroom_assignments add constraint homeroom_assignments_teacher_id_fkey FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE RESTRICT;

alter table public.semesters add constraint semesters_academic_year_id_code_key UNIQUE (academic_year_id, code);

alter table public.semesters add constraint semesters_academic_year_id_fkey FOREIGN KEY (academic_year_id) REFERENCES academic_years(id) ON DELETE RESTRICT;

alter table public.semesters add constraint semesters_check CHECK ((ends_on > starts_on));

alter table public.semesters add constraint semesters_pkey PRIMARY KEY (id);

alter table public.students add constraint students_class_id_fkey FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE RESTRICT;

alter table public.students add constraint students_pkey PRIMARY KEY (id);

alter table public.students add constraint students_status_check CHECK ((status = ANY (ARRAY['ACTIVE'::text, 'PAUSED'::text, 'GRADUATED'::text, 'WITHDRAWN'::text])));

alter table public.students add constraint students_student_code_key UNIQUE (student_code);

alter table public.subjects add constraint subjects_credits_check CHECK (((credits >= 1) AND (credits <= 30)));

alter table public.subjects add constraint subjects_faculty_id_fkey FOREIGN KEY (faculty_id) REFERENCES faculties(id) ON DELETE RESTRICT;

alter table public.subjects add constraint subjects_pkey PRIMARY KEY (id);

alter table public.subjects add constraint subjects_subject_code_key UNIQUE (subject_code);

alter table public.teachers add constraint teachers_faculty_id_fkey FOREIGN KEY (faculty_id) REFERENCES faculties(id) ON DELETE RESTRICT;

alter table public.teachers add constraint teachers_pkey PRIMARY KEY (id);

alter table public.teachers add constraint teachers_teacher_code_key UNIQUE (teacher_code);

alter table public.teaching_assignments add constraint teaching_assignments_assigned_by_fkey FOREIGN KEY (assigned_by) REFERENCES auth.users(id) ON DELETE SET NULL;

alter table public.teaching_assignments add constraint teaching_assignments_course_section_id_fkey FOREIGN KEY (course_section_id) REFERENCES course_sections(id) ON DELETE CASCADE;

alter table public.teaching_assignments add constraint teaching_assignments_course_section_id_teacher_id_key UNIQUE (course_section_id, teacher_id);

alter table public.teaching_assignments add constraint teaching_assignments_pkey PRIMARY KEY (id);

alter table public.teaching_assignments add constraint teaching_assignments_teacher_id_fkey FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE RESTRICT;

CREATE INDEX idx_appeal_actions_actor ON public.appeal_actions USING btree (actor_id);

CREATE INDEX idx_appeal_actions_appeal ON public.appeal_actions USING btree (appeal_id);

CREATE INDEX idx_appeals_enrollment ON public.appeals USING btree (enrollment_id);

CREATE INDEX idx_appeals_status ON public.appeals USING btree (status, submitted_at);

CREATE INDEX idx_appeals_student ON public.appeals USING btree (student_id);

CREATE INDEX idx_audit_logs_actor ON public.audit_logs USING btree (actor_id);

CREATE INDEX idx_classes_faculty ON public.classes USING btree (faculty_id);

CREATE INDEX idx_course_sections_subject ON public.course_sections USING btree (subject_id);

CREATE INDEX idx_enrollments_student ON public.enrollments USING btree (student_id);

CREATE INDEX idx_final_results_finalized_by ON public.final_results USING btree (finalized_by);

CREATE INDEX idx_grade_history_actor ON public.grade_history USING btree (actor_id);

CREATE INDEX idx_grade_history_component ON public.grade_history USING btree (grade_component_id);

CREATE INDEX idx_grade_history_enrollment ON public.grade_history USING btree (enrollment_id, created_at DESC);

CREATE INDEX idx_grade_records_component ON public.grade_records USING btree (grade_component_id);

CREATE INDEX idx_grade_records_entered_by ON public.grade_records USING btree (entered_by);

CREATE INDEX idx_grade_unlocks_consumed_by ON public.grade_unlocks USING btree (consumed_by);

CREATE INDEX idx_grade_unlocks_created_by ON public.grade_unlocks USING btree (created_by);

CREATE INDEX idx_grade_unlocks_enrollment ON public.grade_unlocks USING btree (enrollment_id);

CREATE INDEX idx_homeroom_active ON public.homeroom_assignments USING btree (teacher_id, class_id, academic_year_id);

CREATE INDEX idx_homeroom_assigned_by ON public.homeroom_assignments USING btree (assigned_by);

CREATE INDEX idx_homeroom_year ON public.homeroom_assignments USING btree (academic_year_id);

CREATE INDEX idx_students_class ON public.students USING btree (class_id);

CREATE INDEX idx_subjects_faculty ON public.subjects USING btree (faculty_id);

CREATE INDEX idx_teachers_faculty ON public.teachers USING btree (faculty_id);

CREATE INDEX idx_teaching_assigned_by ON public.teaching_assignments USING btree (assigned_by);

CREATE INDEX idx_teaching_teacher ON public.teaching_assignments USING btree (teacher_id, course_section_id);
