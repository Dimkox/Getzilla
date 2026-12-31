-- Continuation contract of the Factory cycle (GZDEV-425, GZDEV-426).
-- One row of state says which stage holds the intake and the publication; every transition
-- appends one structured event. Only cycle_record_v1 writes, in one transaction, under the
-- sequence number its writer read: a second or stale writer on the same sequence is refused.
CREATE SEQUENCE factory.cycle_events_seq START 1;

CREATE TABLE factory.cycle_state (
  id integer PRIMARY KEY CHECK (id = 1),
  seq bigint NOT NULL UNIQUE,
  schema_version integer NOT NULL CHECK (schema_version = 1),
  stage text NOT NULL CHECK (stage IN
    ('idle','qualify','quiesce','intake_off','release','rebind','restart','resume','blocked')),
  target char(40) CHECK (target ~ '^[0-9a-f]{40}$'),
  previous char(40) CHECK (previous ~ '^[0-9a-f]{40}$'),
  previous_issue bigint CHECK (previous_issue > 0),
  issue bigint CHECK (issue > 0),
  attempt integer NOT NULL CHECK (attempt BETWEEN 0 AND 3),
  since bigint NOT NULL CHECK (since >= 0),
  reason text CHECK (reason IS NULL OR reason ~ '^[a-z0-9_]{1,120}$'),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE factory.cycle_events (
  seq bigint PRIMARY KEY DEFAULT nextval('factory.cycle_events_seq'),
  ts bigint NOT NULL CHECK (ts > 0),
  task_id text NOT NULL CHECK (task_id ~ '^[a-z0-9-]{1,80}$'),
  run_id bigint CHECK (run_id > 0),
  stage text NOT NULL CHECK (stage IN
    ('idle','qualify','quiesce','intake_off','release','rebind','restart','resume','blocked')),
  status text NOT NULL CHECK (status IN ('PASS','FAIL','BLOCKED','RETRY')),
  exact_sha char(40) CHECK (exact_sha IS NULL OR exact_sha ~ '^[0-9a-f]{40}$'),
  previous_sha char(40) CHECK (previous_sha IS NULL OR previous_sha ~ '^[0-9a-f]{40}$'),
  issue bigint CHECK (issue > 0),
  attempt integer NOT NULL CHECK (attempt BETWEEN 0 AND 3),
  evidence_ref text CHECK (evidence_ref IS NULL OR octet_length(evidence_ref) <= 512),
  reason_code text NOT NULL CHECK (reason_code ~ '^[a-z0-9_]{1,120}$'),
  action text CHECK (action IS NULL OR action ~ '^[a-z_]{1,40}$'),
  duration bigint CHECK (duration IS NULL OR duration >= 0)
);
CREATE INDEX cycle_events_ts ON factory.cycle_events (ts);

CREATE FUNCTION factory.cycle_record_v1(
  p_expected_seq bigint, p_stage text, p_target text, p_previous text, p_previous_issue bigint,
  p_issue bigint, p_attempt integer, p_since bigint, p_reason text, p_status text, p_run_id bigint,
  p_evidence_ref text, p_ts bigint, p_task_id text, p_action text, p_duration bigint, p_event_reason text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
DECLARE
  v_seq bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(61643746790020037);
  SELECT cs.seq INTO v_seq FROM factory.cycle_state cs WHERE cs.id = 1 FOR UPDATE;
  -- 0 expects an empty store (the reader answers 0 for no row).
  IF (v_seq IS NULL AND p_expected_seq IS NOT NULL AND p_expected_seq <> 0)
     OR (v_seq IS NOT NULL AND v_seq IS DISTINCT FROM p_expected_seq) THEN
    RAISE EXCEPTION 'cycle_seq_mismatch' USING ERRCODE = '40001';
  END IF;
  IF p_stage IS NULL OR p_stage NOT IN
     ('idle','qualify','quiesce','intake_off','release','rebind','restart','resume','blocked') THEN
    RAISE EXCEPTION 'cycle_stage_invalid' USING ERRCODE = '22023';
  END IF;
  IF p_status IS NULL OR p_status NOT IN ('PASS','FAIL','BLOCKED','RETRY') THEN
    RAISE EXCEPTION 'cycle_status_invalid' USING ERRCODE = '22023';
  END IF;
  IF p_stage = 'idle' THEN
    IF p_target IS NOT NULL OR p_previous IS NOT NULL OR p_previous_issue IS NOT NULL OR p_issue IS NOT NULL
       OR p_attempt IS NULL OR p_attempt <> 0 OR p_reason IS NOT NULL THEN
      RAISE EXCEPTION 'cycle_idle_shape' USING ERRCODE = '22023';
    END IF;
  ELSE
    IF p_target IS NULL OR p_previous IS NULL OR p_attempt IS NULL OR p_attempt NOT BETWEEN 1 AND 3
       OR p_target !~ '^[0-9a-f]{40}$' OR p_previous !~ '^[0-9a-f]{40}$' THEN
      RAISE EXCEPTION 'cycle_active_shape' USING ERRCODE = '22023';
    END IF;
    IF p_stage = 'blocked' AND p_reason IS NULL THEN
      RAISE EXCEPTION 'cycle_blocked_reason' USING ERRCODE = '22023';
    END IF;
  END IF;
  IF p_since IS NULL OR p_ts IS NULL OR p_since < 0 OR p_since > p_ts THEN
    RAISE EXCEPTION 'cycle_since_invalid' USING ERRCODE = '22023';
  END IF;
  IF p_task_id IS NULL OR p_task_id !~ '^[a-z0-9-]{1,80}$' THEN
    RAISE EXCEPTION 'cycle_task_invalid' USING ERRCODE = '22023';
  END IF;
  IF p_event_reason IS NULL OR p_event_reason !~ '^[a-z0-9_]{1,120}$' THEN
    RAISE EXCEPTION 'cycle_reason_invalid' USING ERRCODE = '22023';
  END IF;
  v_seq := nextval('factory.cycle_events_seq');
  INSERT INTO factory.cycle_state (id, seq, schema_version, stage, target, previous, previous_issue, issue,
                                   attempt, since, reason, updated_at)
    VALUES (1, v_seq, 1, p_stage, p_target, p_previous, p_previous_issue, p_issue, p_attempt, p_since, p_reason,
            to_timestamp(p_ts))
  ON CONFLICT (id) DO UPDATE SET seq = EXCLUDED.seq, stage = EXCLUDED.stage, target = EXCLUDED.target,
    previous = EXCLUDED.previous, previous_issue = EXCLUDED.previous_issue, issue = EXCLUDED.issue,
    attempt = EXCLUDED.attempt, since = EXCLUDED.since, reason = EXCLUDED.reason,
    updated_at = EXCLUDED.updated_at;
  INSERT INTO factory.cycle_events (seq, ts, task_id, run_id, stage, status, exact_sha, previous_sha, issue,
                                    attempt, evidence_ref, reason_code, action, duration)
    VALUES (v_seq, p_ts, p_task_id, p_run_id, p_stage, p_status, p_target, p_previous, p_issue, p_attempt,
            p_evidence_ref, p_event_reason, p_action, p_duration);
  PERFORM pg_notify('factory_cycle', v_seq::text);
  RETURN v_seq;
END $$;
REVOKE ALL ON FUNCTION factory.cycle_record_v1(bigint, text, text, text, bigint, bigint, integer, bigint, text,
  text, bigint, text, bigint, text, text, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.cycle_record_v1(bigint, text, text, text, bigint, bigint, integer, bigint, text,
  text, bigint, text, bigint, text, text, bigint, text) TO factory_runtime;
REVOKE ALL ON factory.cycle_state, factory.cycle_events FROM PUBLIC;
GRANT SELECT ON factory.cycle_state, factory.cycle_events TO factory_runtime, factory_audit_reader;
