-- Supabase 성능 점검(unindexed_foreign_keys) 8건: 외래 키를 덮는 색인을 추가한다.
-- 부모 행을 지우거나 키를 바꿀 때, 그리고 차수 삭제·묶음 보고서·자산 합치기 조회에서 전체 탐색을 피한다.
-- 표가 작아 잠금 시간이 짧으므로 일반 create index 를 쓴다(마이그레이션은 트랜잭션 안에서 실행된다).

create index if not exists assessment_run_appends_run_tenant_idx
  on public.assessment_run_appends (assessment_run_id, tenant_id);
create index if not exists assessment_run_deletions_actor_idx
  on public.assessment_run_deletions (actor_user_id);
create index if not exists assessment_run_deletions_run_tenant_idx
  on public.assessment_run_deletions (assessment_run_id, tenant_id);
create index if not exists assessment_runs_deleted_by_idx
  on public.assessment_runs (deleted_by);
create index if not exists asset_contacts_asset_tenant_idx
  on public.asset_contacts (asset_id, tenant_id);
create index if not exists asset_merges_merged_by_idx
  on public.asset_merges (merged_by);
create index if not exists bundle_report_jobs_bundle_tenant_idx
  on public.bundle_report_jobs (bundle_id, tenant_id);
create index if not exists remediation_tasks_merged_into_idx
  on public.remediation_tasks (merged_into_task_id, tenant_id);
