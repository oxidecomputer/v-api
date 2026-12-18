DROP INDEX mapper_invite_group_idx;
DELETE FROM mapper WHERE kind = 'invite';
ALTER TABLE mapper DROP COLUMN group_id;
ALTER TABLE mapper DROP COLUMN kind;
