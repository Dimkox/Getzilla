-- Match Python contract serialization independently of the database collation.
CREATE OR REPLACE FUNCTION factory.execution_canonical_json(p_value jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,factory AS $$
DECLARE
  canonical text;
BEGIN
  CASE jsonb_typeof(p_value)
    WHEN 'object' THEN
      SELECT '{'||COALESCE(string_agg(
        to_jsonb(key)::text||':'||factory.execution_canonical_json(value),
        ',' ORDER BY convert_to(key,'UTF8')
      ),'')||'}'
      INTO canonical
      FROM jsonb_each(p_value);
    WHEN 'array' THEN
      SELECT '['||COALESCE(string_agg(
        factory.execution_canonical_json(value),
        ',' ORDER BY position
      ),'')||']'
      INTO canonical
      FROM jsonb_array_elements(p_value) WITH ORDINALITY AS item(value,position);
    ELSE
      canonical=p_value::text;
  END CASE;
  RETURN canonical;
END;
$$;


-- Match the five components persisted by V2. Historical V1 proposals omit
-- both cache fields and their observations store zero for those components.
CREATE OR REPLACE FUNCTION factory.execution_finalize_context(
  p_task_id uuid,
  p_run_id uuid,
  p_owner text,
  p_fence bigint,
  p_legacy_packet_digest char(64),
  p_packet_digest char(64)
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE
  result jsonb;
  v_terminal_sequence bigint;
  v_max_events bigint;
  v_authoritative_max_events bigint;
BEGIN
  IF NOT factory.capacity_lock_run(p_run_id) THEN RETURN NULL; END IF;
  PERFORM 1 FROM factory.tasks t
    JOIN factory.runs r ON r.run_id=t.current_run_id AND r.task_id=t.task_id
    JOIN factory.capacity_allocations a ON a.run_id=r.run_id AND a.task_id=t.task_id
    JOIN factory.execution_packets p ON p.run_id=r.run_id AND p.task_id=t.task_id
    JOIN factory.execution_manifests m ON m.run_id=p.run_id AND m.packet_digest=p.packet_digest
    WHERE t.task_id=p_task_id AND r.run_id=p_run_id AND r.owner_id=p_owner
      AND r.fence=p_fence AND r.packet_digest=p_legacy_packet_digest
      AND t.packet_digest=p_legacy_packet_digest AND t.current_fence=p_fence
      AND p.packet_digest=p_packet_digest AND t.state='leased' AND r.state='leased'
      AND r.released_at IS NULL AND a.released_at IS NULL AND m.terminal_at IS NULL
      AND r.lease_expires_at>clock_timestamp() AND t.deadline_at>clock_timestamp()
    FOR UPDATE OF t,r,m;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT jsonb_build_object(
    'repository_id',t.repository_id,
    'workspace_handle',m.workspace_handle,
    'input_head_sha',p.body#>>'{authority,exact_head_sha}',
    'run_manifest_digest',m.manifest_digest,
    'terminal_stage',CASE terminal.body->>'terminal_type'
      WHEN 'run.completed' THEN 'completed'
      WHEN 'run.failed' THEN 'failed'
      WHEN 'run.needs_human' THEN 'needs_human'
      ELSE NULL END,
    'm4_status',factory.execution_m4_status(
      p_task_id,p_run_id,terminal.body->>'terminal_type',
      terminal.body->>'failure_class',attempt.attempt_no
    ),
    'failure_class',CASE WHEN terminal.body->>'terminal_type'='run.failed'
      THEN terminal.body->>'failure_class' ELSE NULL END,
    'failure_reason',CASE terminal.body->>'terminal_type'
      WHEN 'run.failed' THEN terminal.body->>'diagnostic'
      WHEN 'run.needs_human' THEN terminal.body->>'reason'
      ELSE NULL END,
    'terminal_proposal_digest',trim(terminal.idempotency_key),
    'artifact_digests',COALESCE((SELECT jsonb_agg(trim(x.idempotency_key) ORDER BY trim(x.idempotency_key)) FROM factory.execution_proposals x WHERE x.run_id=p_run_id AND x.proposal_kind='artifact'),'[]'::jsonb),
    'note_digests',COALESCE((SELECT jsonb_agg(trim(x.idempotency_key) ORDER BY trim(x.idempotency_key)) FROM factory.execution_proposals x WHERE x.run_id=p_run_id AND x.proposal_kind='note'),'[]'::jsonb),
    'usage_digests',COALESCE((SELECT jsonb_agg(trim(x.idempotency_key) ORDER BY trim(x.idempotency_key)) FROM factory.execution_proposals x WHERE x.run_id=p_run_id AND x.proposal_kind='usage'),'[]'::jsonb),
    'diagnostic_digests','[]'::jsonb
  ),terminal.producer_sequence,(p.body#>>'{limits,max_events}')::bigint,t.event_limit
    INTO result,v_terminal_sequence,v_max_events,v_authoritative_max_events
  FROM factory.tasks t
  JOIN factory.execution_packets p ON p.task_id=t.task_id AND p.run_id=p_run_id AND p.packet_digest=p_packet_digest
  JOIN factory.execution_manifests m ON m.run_id=p.run_id AND m.packet_digest=p.packet_digest
  JOIN factory.attempts attempt ON attempt.run_id=p.run_id
  JOIN factory.execution_proposals terminal ON terminal.run_id=p.run_id AND terminal.proposal_kind='terminal'
  WHERE t.task_id=p_task_id;
  IF result->>'terminal_stage' IS NULL OR result->>'m4_status' IS NULL
    OR v_max_events NOT BETWEEN 1 AND 100000
    OR v_max_events IS DISTINCT FROM v_authoritative_max_events
    OR v_terminal_sequence>v_max_events
  THEN RETURN NULL; END IF;
  IF result->>'terminal_stage'='failed' AND (
    result->>'failure_class' NOT IN (
      'database_unavailable','worker_lost','provider_transport_unavailable',
      'temporary_resource_exhaustion','validation','policy','authentication',
      'unsupported_capability','budget','security','stale_input','protocol','provider_quality'
    ) OR COALESCE(octet_length(result->>'failure_reason'),0) NOT BETWEEN 1 AND 4096
  ) THEN RETURN NULL; END IF;
  IF result->>'terminal_stage'='needs_human'
    AND COALESCE(octet_length(result->>'failure_reason'),0) NOT BETWEEN 1 AND 4096
  THEN RETURN NULL; END IF;
  IF EXISTS (
    SELECT 1 FROM factory.execution_proposals proposal
    LEFT JOIN factory.execution_artifact_attestations attestation
      ON attestation.run_id=proposal.run_id
      AND attestation.producer_sequence=proposal.producer_sequence
      AND attestation.consumed_proposal_digest=proposal.idempotency_key
    WHERE proposal.run_id=p_run_id AND proposal.proposal_kind='artifact'
      AND (
        attestation.artifact_attestation_digest IS NULL
        OR attestation.consumed_at IS NULL
        OR trim(attestation.artifact_attestation_digest)
          IS DISTINCT FROM proposal.body->>'artifact_attestation_digest'
        OR attestation.task_id IS DISTINCT FROM proposal.task_id
        OR attestation.packet_digest IS DISTINCT FROM proposal.packet_digest
        OR attestation.author_role IS DISTINCT FROM proposal.body->>'author_role'
        OR attestation.artifact_class IS DISTINCT FROM proposal.body->>'artifact_class'
        OR attestation.path IS DISTINCT FROM proposal.body->>'path'
        OR trim(attestation.sha256) IS DISTINCT FROM proposal.body->>'sha256'
        OR attestation.size_bytes::text IS DISTINCT FROM proposal.body->>'size_bytes'
        OR attestation.media_type IS DISTINCT FROM proposal.body->>'media_type'
      )
  ) THEN RETURN NULL; END IF;
  IF EXISTS (
    SELECT 1 FROM factory.execution_proposals proposal
    LEFT JOIN factory.usage_observations usage
      ON usage.run_id=proposal.run_id
      AND usage.provider_call_id=proposal.body->>'provider_call_id'
    WHERE proposal.run_id=p_run_id AND proposal.proposal_kind='usage'
      AND (
        usage.observation_id IS NULL
        OR usage.task_id IS DISTINCT FROM proposal.task_id
        OR trim(usage.price_table_digest) IS DISTINCT FROM proposal.body->>'price_table_digest'
        OR usage.cost_usd_micros::text IS DISTINCT FROM proposal.body->>'cost_usd_micros'
        OR usage.cached_input_tokens IS DISTINCT FROM COALESCE((proposal.body->>'cached_input_tokens')::bigint,0)
        OR usage.cache_write_tokens IS DISTINCT FROM COALESCE((proposal.body->>'cache_write_tokens')::bigint,0)
        OR usage.token_units IS DISTINCT FROM (
          (proposal.body->>'input_tokens')::numeric
          +(proposal.body->>'output_tokens')::bigint
          +(proposal.body->>'reasoning_tokens')::bigint
          +usage.cached_input_tokens
          +usage.cache_write_tokens
        )
        OR usage.output_bytes::text IS DISTINCT FROM proposal.body->>'output_bytes'
      )
  ) OR EXISTS (
    SELECT 1 FROM factory.usage_observations usage
    WHERE usage.run_id=p_run_id AND NOT EXISTS (
      SELECT 1 FROM factory.execution_proposals proposal
      WHERE proposal.run_id=usage.run_id AND proposal.proposal_kind='usage'
        AND proposal.body->>'provider_call_id'=usage.provider_call_id
    )
  ) OR EXISTS (
    SELECT 1 FROM factory.execution_proposals proposal
    WHERE proposal.run_id=p_run_id AND proposal.proposal_kind='usage'
    GROUP BY proposal.body->>'provider_call_id' HAVING count(*)<>1
  ) THEN RETURN NULL; END IF;
  RETURN result;
END;
$$;
