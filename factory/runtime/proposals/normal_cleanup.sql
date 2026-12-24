-- UNINSTALLED REVIEW PROPOSAL. Not a packaged migration; no GRANT or settlement.
-- Test only against a disposable migrated database. Never apply to a live DB.
CREATE TABLE factory.normal_cleanup_proposal (
  run_id uuid PRIMARY KEY,
  task_id uuid NOT NULL,
  intent_id uuid NOT NULL REFERENCES factory.accepted_intents(intent_id) ON DELETE RESTRICT,
  repository_id text NOT NULL CHECK (octet_length(repository_id) BETWEEN 1 AND 128),
  source_digest char(64) NOT NULL CHECK (source_digest ~ '^[0-9a-f]{64}$'),
  execution_fence bigint NOT NULL CHECK (execution_fence>0),
  execution_owner text NOT NULL,
  packet_digest char(64) NOT NULL,
  manifest_digest char(64) NOT NULL,
  workspace_handle text NOT NULL CHECK (workspace_handle ~ '^workspace:[0-9a-f]{64}$'),
  result_digest char(64) NOT NULL UNIQUE REFERENCES factory.workspace_results(workspace_result_digest) ON DELETE RESTRICT,
  terminal_stage text NOT NULL CHECK (terminal_stage IN ('completed','failed','needs_human')),
  input_head_sha char(40) NOT NULL CHECK (input_head_sha ~ '^[0-9a-f]{40}$'),
  result_head_sha char(40) NOT NULL CHECK (result_head_sha ~ '^[0-9a-f]{40}$'),
  identity_digest char(64) NOT NULL UNIQUE CHECK (identity_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  claim_fence bigint NOT NULL DEFAULT 0 CHECK (claim_fence IN (0,1)),
  claim_token uuid UNIQUE,
  claim_request uuid UNIQUE,
  claim_principal name,
  claim_expires_at timestamptz,
  FOREIGN KEY (run_id,task_id) REFERENCES factory.runs(run_id,task_id) ON DELETE RESTRICT,
  FOREIGN KEY (packet_digest,run_id) REFERENCES factory.execution_packets(packet_digest,run_id) ON DELETE RESTRICT,
  FOREIGN KEY (manifest_digest,run_id) REFERENCES factory.execution_manifests(manifest_digest,run_id) ON DELETE RESTRICT,
  CHECK ((claim_fence=0 AND claim_token IS NULL AND claim_request IS NULL AND claim_principal IS NULL AND claim_expires_at IS NULL)
     OR (claim_fence=1 AND claim_token IS NOT NULL AND claim_request IS NOT NULL AND claim_principal IS NOT NULL AND claim_expires_at IS NOT NULL))
);
REVOKE ALL ON factory.normal_cleanup_proposal FROM PUBLIC,factory_runtime,factory_artifact_attestor,factory_audit_reader;

CREATE FUNCTION factory.normal_cleanup_proposal_capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE
  v record;
  v_identity text;
BEGIN
  -- This AFTER INSERT runs before canonical finalization releases the run.
  -- There is no client-supplied claim of completion or new execution authority.
  SELECT t.intent_id,t.repository_id,trim(i.source_digest) AS source_digest,
    r.fence,r.owner_id,m.workspace_handle,p.body#>>'{authority,exact_head_sha}' AS input_head_sha
    INTO STRICT v
    FROM factory.runs r JOIN factory.tasks t ON r.task_id=t.task_id
    JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
    JOIN factory.capacity_allocations a ON a.run_id=r.run_id AND a.task_id=r.task_id
    JOIN factory.execution_manifests m ON m.run_id=r.run_id AND m.task_id=t.task_id
    JOIN factory.execution_packets p ON p.run_id=r.run_id AND p.task_id=t.task_id AND p.packet_digest=m.packet_digest
    WHERE r.run_id=NEW.run_id AND r.task_id=NEW.task_id
      AND t.current_run_id=r.run_id AND t.current_fence=r.fence AND t.state='leased'
      AND r.state='leased' AND r.released_at IS NULL AND a.released_at IS NULL
      AND m.terminal_at IS NULL AND m.manifest_digest=NEW.run_manifest_digest
      AND p.packet_digest=NEW.task_packet_digest
      AND trim(i.intent_digest)=p.body->>'legacy_intent_digest'
      AND t.repository_id=p.body->>'repository_id'
      AND t.repository_id=NEW.workspace_snapshot->>'repository_id'
      AND m.workspace_handle=NEW.workspace_snapshot->>'workspace_handle'
      AND p.body#>>'{authority,exact_head_sha}'=NEW.workspace_snapshot->>'input_head_sha'
      AND trim(NEW.exact_head_sha)=NEW.workspace_snapshot->>'result_head_sha';
  v_identity=factory.execution_contract_hash('getzilla.normal-cleanup-proposal/v1',jsonb_build_object(
    'task_id',NEW.task_id::text,'run_id',NEW.run_id::text,'intent_id',v.intent_id::text,
    'repository_id',v.repository_id,'source_digest',v.source_digest,
    'execution_fence',v.fence,'execution_owner',v.owner_id,
    'packet_digest',trim(NEW.task_packet_digest),'manifest_digest',trim(NEW.run_manifest_digest),
    'workspace_handle',v.workspace_handle,'result_digest',trim(NEW.workspace_result_digest),
    'terminal_stage',NEW.terminal_stage,'input_head_sha',v.input_head_sha,
    'result_head_sha',trim(NEW.exact_head_sha)));
  INSERT INTO factory.normal_cleanup_proposal(run_id,task_id,intent_id,repository_id,source_digest,
    execution_fence,execution_owner,packet_digest,manifest_digest,workspace_handle,result_digest,
    terminal_stage,input_head_sha,result_head_sha,identity_digest)
  VALUES(NEW.run_id,NEW.task_id,v.intent_id,v.repository_id,v.source_digest,v.fence,v.owner_id,
    NEW.task_packet_digest,NEW.run_manifest_digest,v.workspace_handle,NEW.workspace_result_digest,
    NEW.terminal_stage,v.input_head_sha,NEW.exact_head_sha,v_identity);
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION factory.normal_cleanup_proposal_capture() FROM PUBLIC,factory_runtime,factory_artifact_attestor,factory_audit_reader;
CREATE TRIGGER normal_cleanup_proposal_capture AFTER INSERT ON factory.workspace_results
  FOR EACH ROW EXECUTE FUNCTION factory.normal_cleanup_proposal_capture();

-- Proposed reservation only. Runtime has no EXECUTE privilege in this draft.
-- No settlement/reclaim port until independent process custody/readback exists.
CREATE FUNCTION factory.normal_cleanup_proposal_claim(p_run_id uuid,p_identity char(64),
  p_request uuid,p_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE
  v factory.normal_cleanup_proposal%ROWTYPE;
BEGIN
  PERFORM factory.execution_recovery_require_bounds();
  IF current_setting('role') <> 'factory_runtime'
    OR NOT pg_has_role(session_user,'factory_runtime','MEMBER')
    OR p_run_id IS NULL OR p_identity IS NULL OR p_request IS NULL
    OR p_seconds IS NULL OR p_seconds NOT BETWEEN 1 AND 30
  THEN RETURN NULL; END IF;
  SELECT j.* INTO v FROM factory.normal_cleanup_proposal j
    JOIN factory.runs r ON r.run_id=j.run_id AND r.task_id=j.task_id
    JOIN factory.capacity_allocations a ON a.run_id=j.run_id AND a.task_id=j.task_id
    JOIN factory.execution_manifests m ON m.manifest_digest=j.manifest_digest AND m.run_id=j.run_id
    JOIN factory.workspace_results w ON w.workspace_result_digest=j.result_digest AND w.run_id=j.run_id
    WHERE j.run_id=p_run_id AND j.identity_digest=p_identity
      AND r.released_at IS NOT NULL AND a.released_at IS NOT NULL
      AND r.fence=j.execution_fence AND r.owner_id=j.execution_owner
      AND m.terminal_at IS NOT NULL AND m.stage=j.terminal_stage AND m.workspace_handle=j.workspace_handle
      AND w.exact_head_sha=j.result_head_sha
    FOR UPDATE OF j SKIP LOCKED;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v.claim_fence=0 THEN
    UPDATE factory.normal_cleanup_proposal SET claim_fence=1,claim_token=gen_random_uuid(),
      claim_request=p_request,claim_principal=session_user,
      claim_expires_at=clock_timestamp()+p_seconds*interval '1 second'
      WHERE run_id=p_run_id RETURNING * INTO v;
  ELSIF v.claim_request<>p_request OR v.claim_principal<>session_user
    OR v.claim_expires_at<=clock_timestamp()
  THEN RETURN NULL;
  END IF;
  RETURN jsonb_build_object('identity_digest',trim(v.identity_digest),'run_id',v.run_id::text,
    'claim_fence',v.claim_fence,'claim_token',v.claim_token::text,'claim_expires_at',to_jsonb(v.claim_expires_at));
END;
$$;
REVOKE ALL ON FUNCTION factory.normal_cleanup_proposal_claim(uuid,char,uuid,integer) FROM PUBLIC,factory_runtime,factory_artifact_attestor,factory_audit_reader;
