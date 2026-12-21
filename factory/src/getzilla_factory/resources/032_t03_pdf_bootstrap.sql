ALTER TABLE factory.m0_bootstrap_exceptions
  ADD COLUMN pdf_sha256 char(64) CHECK (pdf_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN approved_intent_digest char(64) CHECK (approved_intent_digest ~ '^[0-9a-f]{64}$'),
  ADD COLUMN approved_runtime_login name,
  ADD COLUMN approved_session_id uuid,
  ADD COLUMN approved_actor_id text,
  ADD COLUMN consumed_at timestamptz,
  ADD COLUMN consumed_audit_id bigint REFERENCES factory.audit_log(audit_id),
  ADD CONSTRAINT t03_consumption_requires_receipt CHECK (
    (consumed_at IS NULL) = (consumed_audit_id IS NULL)
  );

CREATE FUNCTION factory.consume_t03_pdf_bootstrap(
  p_issuer text, p_scope text, p_expires_at timestamptz, p_repository_id text,
  p_policy_digest char(64), p_pdf_sha256 char(64), p_intent_digest char(64), p_task_id uuid, p_session_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
BEGIN
  UPDATE factory.m0_bootstrap_exceptions
  SET consumed_at=clock_timestamp(), consumed_audit_id=receipt.audit_id
  FROM factory.tasks AS task
  JOIN factory.accepted_intents AS intent ON intent.intent_id=task.intent_id
  JOIN factory.audit_log AS receipt ON receipt.task_id=task.task_id
  WHERE exception_id='claw-t03-synthetic-pdf-bootstrap' AND issuer=p_issuer
    AND scope='claw-t03-isolated' AND scope=p_scope AND expires_at=p_expires_at AND m0_bootstrap_exceptions.action='task:intake'
    AND m0_bootstrap_exceptions.repository_id=p_repository_id AND m0_bootstrap_exceptions.policy_digest=p_policy_digest
    AND pdf_sha256=p_pdf_sha256 AND approved_intent_digest=p_intent_digest
    AND approved_session_id=p_session_id
    AND receipt.metadata->>'t03_session_id'=p_session_id::text
    AND approved_runtime_login=session_user AND approved_actor_id=receipt.actor_id
    AND approved_actor_id=task.intake_actor_id
    AND revoked_at IS NULL AND consumed_at IS NULL
    AND expires_at>clock_timestamp()
    AND expires_at<=clock_timestamp()+interval '2 hours'
    AND task.task_id=p_task_id AND task.repository_id=p_repository_id
    AND intent.intent_digest=p_intent_digest AND intent.policy_digest=p_policy_digest
    AND receipt.action='intake' AND receipt.reason='accepted'
    AND receipt.metadata->>'t03_pdf_sha256'=p_pdf_sha256
    AND receipt.metadata->>'intent_digest'=p_intent_digest;
  RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION factory.consume_t03_pdf_bootstrap(text,text,timestamptz,text,char,char,char,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.consume_t03_pdf_bootstrap(text,text,timestamptz,text,char,char,char,uuid,uuid) TO factory_runtime;
