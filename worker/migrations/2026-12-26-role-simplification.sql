ALTER TABLE users ADD COLUMN identity_role TEXT CHECK(identity_role IN ('admin', 'user', 'guest'));
UPDATE users SET identity_role = CASE WHEN is_super_admin = 1 THEN 'admin' ELSE 'user' END
WHERE identity_id IS NOT NULL;
