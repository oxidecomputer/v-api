-- Existing events are all activations
ALTER TABLE mapper_event ADD COLUMN event VARCHAR NOT NULL DEFAULT 'activated';
ALTER TABLE mapper_event ALTER COLUMN event DROP DEFAULT;
ALTER TABLE mapper_event ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE mapper_event ADD COLUMN actor_kind VARCHAR NULL;
ALTER TABLE mapper_event ADD COLUMN actor_id UUID NULL;

ALTER TABLE mapper_event ADD CONSTRAINT mapper_event_event
  CHECK (event IN ('created', 'activated', 'revoked'));
-- The user that was mapped. Only activations map a user.
ALTER TABLE mapper_event ADD CONSTRAINT mapper_event_activated_user
  CHECK (event <> 'activated' OR user_id IS NOT NULL);
-- The caller that created or revoked the mapper, if any. Not a foreign key, so that events
-- outlive the principals they name.
ALTER TABLE mapper_event ADD CONSTRAINT mapper_event_actor_kind
  CHECK (actor_kind IN ('user', 'service_account'));
ALTER TABLE mapper_event ADD CONSTRAINT mapper_event_actor_pair
  CHECK ((actor_kind IS NULL) = (actor_id IS NULL));

CREATE INDEX mapper_event_mapper_id_idx ON mapper_event (mapper_id);
