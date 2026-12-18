-- Map our existing users row to the Neon Managed Auth (aka Stack Auth) user id.
-- On every JWT received from Neon, server/auth.go upserts a users row keyed by
-- stack_user_id and reuses the existing int64 users.id as Principal.UserID
-- throughout the rest of the backend. Keeping the int64 identity avoids a
-- repo-wide refactor of everything that holds a user id.

ALTER TABLE users ADD COLUMN IF NOT EXISTS stack_user_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_stack_user_id ON users (stack_user_id)
    WHERE stack_user_id IS NOT NULL;
