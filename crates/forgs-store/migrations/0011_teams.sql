-- Teams (docs/design.md §2): a named group of users inside one org (a root
-- namespace node). A team holds memberships through its subject key
-- `<org id>/team:<team id>`, and its members inherit every role it holds.

CREATE TABLE forgs_team (
    id             TEXT    NOT NULL PRIMARY KEY,
    org_ns_node_id TEXT    NOT NULL REFERENCES forgs_ns_node (id) ON DELETE CASCADE,
    name           TEXT    NOT NULL CHECK (name <> ''),
    name_canonical TEXT    NOT NULL CHECK (name_canonical <> ''),
    created_at     INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX forgs_team_org_name ON forgs_team (org_ns_node_id, lower(name_canonical));

CREATE TABLE forgs_team_member (
    team_id    TEXT    NOT NULL REFERENCES forgs_team (id) ON DELETE CASCADE,
    user_id    TEXT    NOT NULL REFERENCES forgs_user (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (team_id, user_id)
) STRICT;

CREATE INDEX forgs_team_member_by_user ON forgs_team_member (user_id);

-- Team subjects carry no foreign key in forgs_membership (the subject column
-- is a rendered key): drop a team's rows when the team goes. Foreign-key
-- cascades fire triggers, so this also covers the org being deleted.
CREATE TRIGGER forgs_team_delete_memberships AFTER DELETE ON forgs_team BEGIN
    DELETE FROM forgs_membership WHERE subject = OLD.org_ns_node_id || '/team:' || OLD.id;
END;

-- Lookups of a team's memberships by subject.
CREATE INDEX forgs_membership_by_subject ON forgs_membership (subject);
