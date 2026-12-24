-- Observe only the exact, bounded chain of immutable repair child bindings.
-- The caller still enforces the native graph snapshot, lease and verification.
CREATE FUNCTION factory.semantic_repair_effective_binding(
  p_root_task uuid, p_repository text, p_root_intent char(64), p_owner text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE
  current_task uuid := p_root_task;
  seen uuid[] := ARRAY[p_root_task];
  matches integer;
  child record;
  details jsonb;
  result jsonb := jsonb_build_object('status','ordinary');
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
    WHERE t.task_id=p_root_task AND t.repository_id=p_repository
      AND i.repository_id=t.repository_id AND i.intent_digest=p_root_intent
  ) THEN RETURN jsonb_build_object('status','refused'); END IF;
  FOR depth IN 1..4 LOOP
    SELECT count(*) INTO matches FROM factory.semantic_child_proposals p
    JOIN factory.semantic_child_task_bindings b ON b.child_proposal_digest=p.child_proposal_digest
    WHERE p.parent_task_id=current_task;
    IF matches=0 THEN RETURN result; END IF;
    IF matches<>1 OR depth=4 THEN RETURN jsonb_build_object('status','refused'); END IF;
    SELECT b.child_task_id,trim(b.child_intent_digest) AS intent_digest,
           trim(p.child_proposal_digest) AS source_digest,p.body->>'parent_exact_head_sha' AS head_sha,
           p.parent_task_id,p.parent_run_id,p.parent_fence,p.body->>'parent_workspace_result_digest' AS result_digest,
           p.subject_digest,p.directive_digest,p.body->'finding_identity_digests' AS finding_ids
      INTO child
    FROM factory.semantic_child_proposals p
    JOIN factory.semantic_child_task_bindings b ON b.child_proposal_digest=p.child_proposal_digest
    JOIN factory.tasks t ON t.task_id=b.child_task_id AND t.repository_id=p_repository
    JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.intent_digest=b.child_intent_digest
    WHERE p.parent_task_id=current_task AND p.proposal_state='pending_handoff'
      AND p.body->>'writer_id'=p_owner AND i.repository_id=t.repository_id
      AND t.intake_actor_kind='repair_broker' AND t.intake_actor_id='semantic-repair-child-broker'
      AND t.state NOT IN ('cancelled','superseded','dead')
      AND i.source_type='api' AND i.source_id=trim(p.child_proposal_digest)
      AND i.source_digest=p.child_proposal_digest
      AND i.body#>>'{governance,exact_head_sha}'=p.body->>'parent_exact_head_sha'
      AND NOT EXISTS (SELECT 1 FROM factory.tasks newer
          WHERE newer.repository_id=t.repository_id AND newer.source_type=t.source_type
            AND newer.source_id=t.source_id AND newer.generation>t.generation);
    IF NOT FOUND OR child.child_task_id=ANY(seen) THEN
      RETURN jsonb_build_object('status','refused');
    END IF;
    SELECT jsonb_build_object('directive_digest',trim(d.directive_digest),'findings',
      COALESCE((SELECT jsonb_agg(x.finding ORDER BY x.identity) FROM (
        SELECT DISTINCT ON (f.finding_identity_digest) trim(f.finding_identity_digest) AS identity,
          jsonb_build_object('identity_digest',trim(f.finding_identity_digest),
            'requirement',f.body->'requirement','rule_id',f.body->>'rule_id',
            'message',f.body->>'message','reproduction',f.body->>'reproduction') AS finding
        FROM factory.semantic_findings f
        WHERE f.subject_digest=child.subject_digest
          AND child.finding_ids ? trim(f.finding_identity_digest)
          AND f.body->>'repairable'='true'
          AND f.body->>'category' NOT IN ('security_boundary','authority_violation','contradiction')
        ORDER BY f.finding_identity_digest,f.finding_digest
      ) x),'[]'::jsonb),
      'unproven_requirements',COALESCE((SELECT jsonb_agg(x.entry ORDER BY x.entry::text) FROM (
        SELECT DISTINCT jsonb_build_object('requirement',e->'requirement','evidence_refs',e->'evidence_refs') AS entry
        FROM factory.semantic_coverage c
        CROSS JOIN LATERAL jsonb_array_elements(c.body->'entries') e
        WHERE c.subject_digest=child.subject_digest AND e->>'status'='unproven'
      ) x),'[]'::jsonb)) INTO details
      FROM factory.semantic_directives d
      WHERE d.directive_digest=child.directive_digest AND d.subject_digest=child.subject_digest
        AND d.body->'finding_identity_digests'=child.finding_ids;
    IF details IS NULL OR jsonb_array_length(details->'findings')<>jsonb_array_length(child.finding_ids)
       OR octet_length(details::text)>65536 THEN
      RETURN jsonb_build_object('status','refused');
    END IF;
    result=jsonb_build_object('status','bound','binding',jsonb_build_object(
      'task_id',child.child_task_id::text,'intent_digest',child.intent_digest,
      'source_digest',child.source_digest,'head_sha',child.head_sha,'repair_details',details,
      'parent',jsonb_build_object('task_id',child.parent_task_id::text,'run_id',child.parent_run_id::text,
                                  'fence',child.parent_fence,'result_digest',child.result_digest)));
    current_task=child.child_task_id;
    seen=array_append(seen,current_task);
  END LOOP;
  RETURN jsonb_build_object('status','refused');
END
$$;
REVOKE ALL ON FUNCTION factory.semantic_repair_effective_binding(uuid,text,char,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.semantic_repair_effective_binding(uuid,text,char,text) TO factory_runtime;

-- Exact equivalent of the workflow prerequisite proof, restricted to a persisted repair binding.
-- The original workflow-source predicate is unchanged.
CREATE FUNCTION factory.semantic_workflow_repair_evidence(
  p_task_id uuid, p_repository_id text, p_source_digest char(64),
  p_spec_digest char(64), p_input_head_sha char(40)
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE proof jsonb;
BEGIN
  SELECT jsonb_build_object(
    'result_digest',trim(w.workspace_result_digest),'verdict_digest',trim(v.verdict_digest),
    'packet_digest',trim(p.packet_digest),'run_id',r.run_id::text,'fence',r.fence
  ) INTO proof
  FROM factory.tasks t
  JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
  JOIN factory.semantic_child_task_bindings b ON b.child_task_id=t.task_id
    AND b.child_intent_digest=i.intent_digest AND b.child_proposal_digest=i.source_digest
  JOIN factory.semantic_child_proposals q ON q.child_proposal_digest=b.child_proposal_digest
    AND q.body->>'parent_exact_head_sha'=trim(p_input_head_sha)
  JOIN factory.runs r ON r.task_id=t.task_id AND (
       (t.current_run_id IS NOT NULL AND r.run_id=t.current_run_id AND r.fence=t.current_fence)
       OR (t.current_run_id IS NULL AND t.state='ready_for_human' AND r.state='completed'
           AND r.released_at IS NOT NULL
           AND r.fence=(SELECT max(newer.fence) FROM factory.runs newer WHERE newer.task_id=t.task_id))
  )
  JOIN factory.execution_packets p ON p.run_id=r.run_id AND p.task_id=t.task_id
  JOIN factory.workspace_results w ON w.run_id=r.run_id AND w.task_id=t.task_id
    AND w.task_packet_digest=p.packet_digest AND w.terminal_stage='completed'
  JOIN factory.semantic_subjects s ON s.workspace_result_digest=w.workspace_result_digest
    AND s.task_id=t.task_id AND s.run_id=r.run_id AND s.fence=r.fence
    AND s.owner_id=r.owner_id AND s.task_packet_digest=p.packet_digest
    AND s.run_manifest_digest=w.run_manifest_digest
    AND s.workspace_snapshot_digest=w.workspace_snapshot_digest
    AND s.exact_head_sha=w.exact_head_sha
  JOIN factory.semantic_verdicts v ON v.subject_digest=s.subject_digest
  WHERE t.task_id=p_task_id AND t.repository_id=p_repository_id
    AND i.repository_id=t.repository_id AND i.source_type='api' AND i.source_id=trim(b.child_proposal_digest)
    AND i.source_digest=p_source_digest AND i.spec_digest=p_spec_digest
    AND t.intake_actor_kind='repair_broker' AND t.intake_actor_id='semantic-repair-child-broker'
    AND t.state NOT IN ('cancelled','superseded','dead')
    AND r.packet_digest=t.packet_digest AND p.legacy_packet_digest=t.packet_digest
    AND p.body->>'legacy_intent_digest'=trim(i.intent_digest)
    AND v.body->>'decision'='pass' AND v.body->>'decision_source'='deterministic_adjudicator'
    AND s.input_head_sha=p_input_head_sha
    AND p.body#>>'{authority,exact_head_sha}'=p_input_head_sha
    AND p.body#>>'{authority,spec_digest}'=p_spec_digest
  FOR SHARE OF t,r;
  IF proof IS NOT NULL THEN RETURN jsonb_build_object('proof',proof); END IF;
  IF EXISTS (SELECT 1 FROM factory.workspace_results WHERE task_id=p_task_id) THEN
    RETURN jsonb_build_object('stale',true);
  END IF;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION factory.semantic_workflow_repair_evidence(uuid,text,char,char,char) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.semantic_workflow_repair_evidence(uuid,text,char,char,char) TO factory_runtime;
