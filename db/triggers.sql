-- ═══════════════════════════════════════════════════════════
-- AUDIT LOG IMMUTABILITY + PDPA FUNCTIONS
-- ═══════════════════════════════════════════════════════════

-- Prevent UPDATE on audit_log (PDPA/SOX compliance)
CREATE OR REPLACE FUNCTION audit_log_no_update()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_log entries cannot be modified (PDPA/SOX compliance). Operation: %', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_prevent_update ON audit_log;
CREATE TRIGGER audit_log_prevent_update
    BEFORE UPDATE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_no_update();

-- Prevent DELETE except via retention job
CREATE OR REPLACE FUNCTION audit_log_restricted_delete()
RETURNS TRIGGER AS $$
BEGIN
    IF current_setting('app.retention_cleanup', true) IS DISTINCT FROM 'true' THEN
        RAISE EXCEPTION 'audit_log delete only allowed via retention job';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_restrict_delete ON audit_log;
CREATE TRIGGER audit_log_restrict_delete
    BEFORE DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_restricted_delete();

-- Hash chain integrity check
CREATE OR REPLACE FUNCTION verify_audit_chain()
RETURNS TABLE(broken_at_id BIGINT, broken_at_time TIMESTAMPTZ) AS $$
BEGIN
    RETURN QUERY
    SELECT a.id, a.created_at
    FROM audit_log a
    LEFT JOIN audit_log b ON b.id = a.id - 1
    WHERE a.id > 1 AND b.hash IS DISTINCT FROM a.prev_hash
    ORDER BY a.id;
END;
$$ LANGUAGE plpgsql;

-- PDPA Right to Erasure
CREATE OR REPLACE FUNCTION pdpa_erase_user(target_user_id UUID)
RETURNS INT AS $$
DECLARE
    affected INT := 0;
BEGIN
    UPDATE users SET
        username = 'erased_' || substring(target_user_id::text, 1, 8),
        email = NULL,
        full_name = '[ERASED]',
        password_hash = '!ERASED!',
        active = false,
        deleted_at = NOW()
    WHERE id = target_user_id AND deleted_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;

    UPDATE qr_history SET deleted_at = NOW()
    WHERE user_id = target_user_id AND deleted_at IS NULL;

    DELETE FROM templates WHERE user_id = target_user_id;

    UPDATE api_keys SET active = false, revoked_at = NOW()
    WHERE user_id = target_user_id AND active = true;

    UPDATE webhooks SET active = false WHERE user_id = target_user_id;

    UPDATE refresh_tokens SET revoked = true
    WHERE user_id = target_user_id AND revoked = false;

    RETURN affected;
END;
$$ LANGUAGE plpgsql;
