-- Read only one already-bound repair parent through a current writer lease.
-- No state transition, role widening to tables, or new result ledger.
CREATE FUNCTION factory.semantic_repair_execution_parent(
  p_task_id uuid, p_run_id uuid, p_owner text, p_fence bigint, p_packet_digest char(64)
) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
  SELECT jsonb_build_object(
    'task_id', p.parent_task_id::text, 'run_id', p.parent_run_id::text,
    'fence', p.parent_fence, 'result_digest', p.body->>'parent_workspace_result_digest'
  )
  FROM factory.tasks t
  JOIN factory.runs r ON r.run_id=t.current_run_id AND r.task_id=t.task_id
  JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
  JOIN factory.semantic_child_task_bindings b ON b.child_task_id=t.task_id
    AND b.child_intent_digest=i.intent_digest
  JOIN factory.semantic_child_proposals p ON p.child_proposal_digest=b.child_proposal_digest
    AND p.child_proposal_digest=i.source_digest
  WHERE t.task_id=p_task_id AND r.run_id=p_run_id
    AND t.current_fence=p_fence AND r.fence=p_fence AND r.owner_id=p_owner
    AND r.packet_digest=p_packet_digest AND r.role='writer'
    AND r.state='leased' AND r.released_at IS NULL AND r.lease_expires_at>clock_timestamp()
    AND t.deadline_at>clock_timestamp()
    AND t.state IN ('leased','analyzing','implementing','verifying','reviewing')
    AND t.intake_actor_kind='repair_broker' AND t.intake_actor_id='semantic-repair-child-broker'
    AND i.source_type='api' AND i.source_id=trim(p.child_proposal_digest)
    AND factory.semantic_task_claimable(t.task_id,t.intent_id,t.intake_actor_kind,t.intake_actor_id,p_owner,'writer')
$$;
REVOKE ALL ON FUNCTION factory.semantic_repair_execution_parent(uuid,uuid,text,bigint,char) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.semantic_repair_execution_parent(uuid,uuid,text,bigint,char) TO factory_runtime;
