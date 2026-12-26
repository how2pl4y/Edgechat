ALTER TABLE users ADD COLUMN identity_id TEXT;
ALTER TABLE users ADD COLUMN identity_avatar TEXT;
CREATE UNIQUE INDEX idx_users_identity ON users(identity_id);
DROP TRIGGER IF EXISTS protect_last_super_update;
DROP TRIGGER IF EXISTS protect_last_super_delete;
CREATE TRIGGER IF NOT EXISTS protect_last_super_update BEFORE UPDATE ON users
WHEN OLD.identity_id IS NULL AND OLD.is_super_admin = 1 AND OLD.deleted_at IS NULL AND OLD.is_disabled = 0
  AND (OLD.disabled_until IS NULL OR OLD.disabled_until <= CURRENT_TIMESTAMP)
  AND (NEW.is_super_admin = 0 OR NEW.deleted_at IS NOT NULL OR NEW.is_disabled = 1 OR NEW.disabled_until > CURRENT_TIMESTAMP)
  AND NOT EXISTS (SELECT 1 FROM users WHERE id != OLD.id AND is_super_admin = 1 AND deleted_at IS NULL
    AND is_disabled = 0 AND (disabled_until IS NULL OR disabled_until <= CURRENT_TIMESTAMP))
BEGIN SELECT RAISE(ABORT, 'rbac_last_super'); END;
CREATE TRIGGER IF NOT EXISTS protect_last_super_delete BEFORE DELETE ON users
WHEN OLD.identity_id IS NULL AND OLD.is_super_admin = 1 AND OLD.deleted_at IS NULL AND OLD.is_disabled = 0
  AND (OLD.disabled_until IS NULL OR OLD.disabled_until <= CURRENT_TIMESTAMP)
  AND NOT EXISTS (SELECT 1 FROM users WHERE id != OLD.id AND is_super_admin = 1 AND deleted_at IS NULL
    AND is_disabled = 0 AND (disabled_until IS NULL OR disabled_until <= CURRENT_TIMESTAMP))
BEGIN SELECT RAISE(ABORT, 'rbac_last_super'); END;

