-- Additions of this fork, run after schema.sql and the numbered migrations at
-- every startup. They are kept out of the numbered migrations so that upstream
-- can go on using the next numbers, and an older image still opens the database.
-- Rules: every statement is idempotent and only adds; nothing is renamed,
-- dropped or made NOT NULL without a default.

-- A link between two tasks shares their traffic only when the operator made or
-- confirmed it, or when a caller that already saw the source made it. NULL: a
-- link older than this column, whose author is unknown.
ALTER TABLE task_relations ADD COLUMN IF NOT EXISTS trusted BOOLEAN;
ALTER TABLE task_relations ADD COLUMN IF NOT EXISTS trusted_by TEXT NOT NULL DEFAULT '';
ALTER TABLE task_relations ADD COLUMN IF NOT EXISTS trusted_at TIMESTAMPTZ;

-- What the operator decided on a completed "fixed" retest: '' (waiting),
-- confirmed or rejected. NULL: a retest of before, when "fixed" changed the
-- finding by itself.
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS decision TEXT;
ALTER TABLE finding_retests ALTER COLUMN decision SET DEFAULT '';
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS decided_by TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS decided_at TIMESTAMPTZ;

-- The operator let the agents of one chat search the traffic of every task.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS traffic_wide BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS traffic_wide_by TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS traffic_wide_at TIMESTAMPTZ;

-- The tasks whose trigger started a chat, read again at every turn; '{}' for the
-- operator's chat and for a trigger without a task. NULL: a chat older than this
-- column; one a trigger started reads no task data.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS source_task_ids BIGINT[];

-- The capture owner of a bound exchange, saved when the binding was verified.
-- NULL: bound before that was saved; '': found not to be a complete exchange of
-- the finding's task or of its retests.
ALTER TABLE finding_traffic_bindings ADD COLUMN IF NOT EXISTS proof_owner TEXT;

-- Hosts the operator lets through the recording proxy without interception, for
-- one task: their HTTPS traffic is not recorded.
CREATE TABLE IF NOT EXISTS traffic_passthrough_exceptions (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    revoked_by TEXT NOT NULL DEFAULT '',
    revoked_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_traffic_passthrough_active
    ON traffic_passthrough_exceptions(task_id, host) WHERE revoked_at IS NULL;
