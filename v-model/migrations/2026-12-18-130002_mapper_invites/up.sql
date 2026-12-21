-- An invite adds the user with an email to a single group, named by id so that renaming the group
-- does not orphan it
ALTER TABLE mapper ADD COLUMN kind VARCHAR NOT NULL DEFAULT 'rule';
ALTER TABLE mapper ALTER COLUMN kind DROP DEFAULT;
ALTER TABLE mapper ADD COLUMN group_id UUID NULL REFERENCES access_groups (id);

ALTER TABLE mapper ADD CONSTRAINT mapper_kind CHECK (kind IN ('rule', 'invite'));
ALTER TABLE mapper ADD CONSTRAINT mapper_invite_group
  CHECK (kind <> 'invite' OR group_id IS NOT NULL);

CREATE INDEX mapper_invite_group_idx ON mapper (group_id)
  WHERE kind = 'invite' AND deleted_at IS NULL AND depleted_at IS NULL;
