-- 보안 점검 후속: 조치 이력의 복합 외래키(task_id, tenant_id)에 맞는 색인(Supabase 성능 점검 지적).
create index if not exists remediation_events_task_tenant_idx
  on public.remediation_events (task_id, tenant_id);
