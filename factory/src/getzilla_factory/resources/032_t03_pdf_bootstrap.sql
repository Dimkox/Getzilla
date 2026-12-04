ALTER TABLE factory.m0_bootstrap_exceptions
  ADD COLUMN pdf_sha256 char(64) CHECK (pdf_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN approved_intent_digest char(64) CHECK (approved_intent_digest ~ '^[0-9a-f]{64}$'),
  ADD COLUMN consumed_at timestamptz;

CREATE FUNCTION factory.consume_t03_pdf_bootstrap(
  p_issuer text, p_scope text, p_expires_at timestamptz, p_repository_id text,
  p_policy_digest char(64), p_pdf_sha256 char(64), p_intent_digest char(64)
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,factory AS $$
BEGIN
  UPDATE factory.m0_bootstrap_exceptions
  SET consumed_at=clock_timestamp()
  WHERE exception_id='claw-t03-synthetic-pdf-bootstrap' AND issuer=p_issuer
    AND scope='claw-t03-isolated' AND scope=p_scope AND expires_at=p_expires_at AND action='task:intake'
    AND repository_id=p_repository_id AND policy_digest=p_policy_digest
    AND pdf_sha256=p_pdf_sha256 AND approved_intent_digest=p_intent_digest
    AND revoked_at IS NULL AND consumed_at IS NULL
    AND expires_at>clock_timestamp()
    AND expires_at<=clock_timestamp()+interval '2 hours';
  RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION factory.consume_t03_pdf_bootstrap(text,text,timestamptz,text,char,char,char) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION factory.consume_t03_pdf_bootstrap(text,text,timestamptz,text,char,char,char) TO factory_runtime;
