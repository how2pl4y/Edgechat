CREATE TABLE IF NOT EXISTS device_api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 48),
  digest TEXT NOT NULL UNIQUE,
  suffix TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  rotated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_keys_owner ON device_api_keys(user_id, id);
CREATE TRIGGER IF NOT EXISTS revoke_device_keys_on_downgrade
AFTER UPDATE OF identity_role, identity_id, deleted_at ON users
WHEN NEW.identity_id IS NOT OLD.identity_id OR NEW.deleted_at IS NOT NULL
  OR NEW.identity_role IS NULL OR NEW.identity_role = 'guest'
  OR (OLD.identity_role = 'admin' AND NEW.identity_role != 'admin')
BEGIN
  DELETE FROM device_api_keys WHERE user_id = NEW.id;
END;
