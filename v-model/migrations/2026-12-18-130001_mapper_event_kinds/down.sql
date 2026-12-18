DROP INDEX mapper_event_mapper_id_idx;
DELETE FROM mapper_event WHERE event <> 'activated';
ALTER TABLE mapper_event DROP COLUMN actor_id;
ALTER TABLE mapper_event DROP COLUMN actor_kind;
ALTER TABLE mapper_event ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE mapper_event DROP COLUMN event;
