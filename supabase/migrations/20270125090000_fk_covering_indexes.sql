-- 복합 외래 키(대상 id + tenant_id)를 덮는 인덱스가 없던 4곳에 인덱스를 추가한다.
-- 부모 행 삭제·갱신 때 자식 표 전체를 훑지 않게 하고, 조인 조회를 빠르게 한다.
-- (Supabase 성능 점검 unindexed_foreign_keys 안내 정리. 표가 작아 잠금 시간은 무시할 만하다.)
create index if not exists assessment_consultant_reviews_run_tenant_idx
  on public.assessment_consultant_reviews (assessment_run_id, tenant_id);
create index if not exists inspection_item_results_judged_by_tenant_idx
  on public.inspection_item_results (judged_by, tenant_id);
create index if not exists remediation_summaries_result_tenant_idx
  on public.remediation_summaries (inspection_item_result_id, tenant_id);
create index if not exists web_findings_result_tenant_idx
  on public.web_findings (result_id, tenant_id);
