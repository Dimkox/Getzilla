-- Exact historical semantic candidate custody. This read-only predicate does not
-- grant table access or replace the locking workflow_prerequisite_evidence_v1.
CREATE FUNCTION factory.workflow_merge_identity_v1(
  p_task_id uuid, p_repository_id text, p_run_id uuid, p_fence bigint,
  p_result_digest char(64), p_subject_digest char(64), p_verdict_digest char(64),
  p_base_sha char(40), p_head_sha char(40)
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
  SELECT EXISTS (
    SELECT 1 FROM factory.tasks t
    JOIN factory.runs r ON r.task_id=t.task_id AND r.run_id=p_run_id AND r.fence=p_fence
    JOIN factory.workspace_results w ON w.task_id=t.task_id AND w.run_id=r.run_id
      AND w.workspace_result_digest=p_result_digest AND w.exact_head_sha=p_head_sha
      AND w.terminal_stage='completed'
    JOIN factory.semantic_subjects s ON s.task_id=t.task_id AND s.run_id=r.run_id
      AND s.fence=r.fence AND s.repository_id=t.repository_id AND s.owner_id=r.owner_id
      AND s.workspace_result_digest=w.workspace_result_digest AND s.subject_digest=p_subject_digest
      AND s.exact_base_sha=p_base_sha AND s.input_head_sha=p_base_sha AND s.exact_head_sha=w.exact_head_sha
      AND s.task_packet_digest=w.task_packet_digest AND s.run_manifest_digest=w.run_manifest_digest
      AND s.workspace_snapshot_digest=w.workspace_snapshot_digest
    JOIN factory.semantic_verdicts v ON v.subject_digest=s.subject_digest AND v.verdict_digest=p_verdict_digest
    WHERE t.task_id=p_task_id AND t.repository_id=p_repository_id
      AND v.body->>'decision'='pass' AND v.body->>'decision_source'='deterministic_adjudicator'
  )
$$;
REVOKE ALL ON FUNCTION factory.workflow_merge_identity_v1(uuid,text,uuid,bigint,char,char,char,char,char) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.workflow_merge_identity_v1(uuid,text,uuid,bigint,char,char,char,char,char) TO factory_runtime;
