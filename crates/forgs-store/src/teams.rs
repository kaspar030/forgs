//! Teams: named groups of users inside one org (docs/design.md §2).
//!
//! A team belongs to exactly one **org**: a root node of a user-named kind
//! that is not a personal node. It holds memberships like any subject,
//! through its key `<org id>/team:<team id>` ([`SubjectKey::team`]), and its
//! members inherit every role it holds ([`Store::role_chain`]).
//!
//! The **fence**: a team can only be a member of its own org node or of a
//! node below it ([`crate::NsScope::set_member`] refuses anything else with
//! [`StoreError::OutsideTeamOrg`]). App-created roots (tau's `server` node)
//! can never own a team, so no team reaches them.
//!
//! Roles held through a team never satisfy the last-admin guard: that
//! counts direct, active user admins only.

use forgs::schema::{NameRules, Naming};
use forgs::{NsNodeId, SubjectKey, TeamId, UserId};
use sqlx::SqliteConnection;

use crate::error::{from_ts, parse_id, ts, Result, StoreError};
use crate::users::{user_from_row, User, UserRow, USER_COLS};
use crate::{now_ms, Store};

/// The rendered team subject keys of the user whose id is `user_expr` (an
/// SQL expression), as a subquery for `subject IN (...)`.
macro_rules! team_keys_of {
    ($user_expr:literal) => {
        concat!(
            "(SELECT t_.org_ns_node_id || '/team:' || t_.id FROM forgs_team_member tm_
               JOIN forgs_team t_ ON t_.id = tm_.team_id WHERE tm_.user_id = ",
            $user_expr,
            ")"
        )
    };
}
pub(crate) use team_keys_of;

/// A team.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Team {
    /// Immutable id.
    pub id: TeamId,
    /// The org (root namespace node) owning it.
    pub org: NsNodeId,
    /// Display spelling of the name.
    pub name: String,
    /// Canonical name (uniqueness within the org, lookups).
    pub name_canonical: String,
    /// Creation time, epoch seconds.
    pub created_at: u64,
}

impl Team {
    /// The team's subject key, for memberships.
    #[must_use]
    pub fn subject(&self) -> SubjectKey {
        SubjectKey::team(self.org, self.id)
    }
}

type TeamRow = (String, String, String, String, i64);

const TEAM_COLS: &str = "t.id, t.org_ns_node_id, t.name, t.name_canonical, t.created_at";

fn team_from_row((id, org, name, name_canonical, created_at): TeamRow) -> Result<Team> {
    Ok(Team {
        id: parse_id!(TeamId, id)?,
        org: parse_id!(NsNodeId, org)?,
        name,
        name_canonical,
        created_at: from_ts(created_at),
    })
}

/// A team name, canonicalised: the default name rules
/// (`[a-z0-9._-]`, 1..=100, case-folded), and never id-shaped, so a
/// reference to a team by name or by id is never ambiguous.
fn canonical_team_name(raw: &str) -> Result<String> {
    let name = NameRules::default().canonicalise(raw)?;
    if forgs::ids::is_id_shaped(&name) {
        return Err(StoreError::Name(forgs::NameError::IdShaped));
    }
    Ok(name)
}

/// The members of `team`, inside `conn`.
async fn member_ids_tx(conn: &mut SqliteConnection, team: &str) -> Result<Vec<String>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM forgs_team_member WHERE team_id = ?1")
            .bind(team)
            .fetch_all(&mut *conn)
            .await?;
    Ok(rows.into_iter().map(|(u,)| u).collect())
}

/// Delete the workload tokens of every member of `team` whose keys died,
/// inside `conn` (after a change that can end what the team reached).
pub(crate) async fn purge_team_members_tx(conn: &mut SqliteConnection, team: &str) -> Result<()> {
    for user in member_ids_tx(conn, team).await? {
        crate::credentials::purge_dead_key_tokens_for_user_tx(conn, &user).await?;
    }
    Ok(())
}

/// Check that `subject` (a team key) may hold a membership on `ns`, inside
/// `conn`: the team exists, belongs to the org its key names, and `ns` is
/// that org or below it.
pub(crate) async fn check_team_fence_tx(
    conn: &mut SqliteConnection,
    ns: NsNodeId,
    subject: &SubjectKey,
) -> Result<()> {
    let (org, team) = subject.team_ids().ok_or(StoreError::BadSubject)?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT org_ns_node_id FROM forgs_team WHERE id = ?1")
            .bind(team.to_string())
            .fetch_optional(&mut *conn)
            .await?;
    match row {
        Some((o,)) if o == org.to_string() => {}
        _ => return Err(StoreError::Dangling),
    }
    let (inside,): (bool,) = sqlx::query_as(
        "WITH RECURSIVE chain(depth, id) AS (
             SELECT 0, ?1
             UNION ALL
             SELECT chain.depth + 1, n.parent_id FROM forgs_ns_node n
               JOIN chain ON n.id = chain.id
              WHERE n.parent_id IS NOT NULL AND chain.depth < 1000
         )
         SELECT EXISTS (SELECT 1 FROM chain WHERE chain.id = ?2)",
    )
    .bind(ns.to_string())
    .bind(org.to_string())
    .fetch_one(&mut *conn)
    .await?;
    if !inside {
        return Err(StoreError::OutsideTeamOrg);
    }
    Ok(())
}

impl Store {
    /// Create a team named `raw_name` in `org`.
    ///
    /// `org` must be an **org**: a root node of a user-named kind that is
    /// not a personal node. Names follow the default name rules, compare
    /// case-insensitively within the org, and may not be id-shaped.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] (no such node), [`StoreError::NotAnOrg`],
    /// [`StoreError::Name`], [`StoreError::NameTaken`], or a database error.
    pub async fn create_team(&self, org: NsNodeId, raw_name: &str, now: u64) -> Result<TeamId> {
        let canonical = canonical_team_name(raw_name)?;
        let mut tx = self.begin().await?;
        let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT kind, parent_id, personal_of_user_id FROM forgs_ns_node WHERE id = ?1",
        )
        .bind(org.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let (kind, parent, personal) = row.ok_or(StoreError::NotFound)?;
        let user_named = self
            .schema
            .kind(&kind)
            .is_some_and(|k| k.is_root() && k.naming() == Naming::User);
        if parent.is_some() || personal.is_some() || !user_named {
            return Err(StoreError::NotAnOrg);
        }
        let id = TeamId::generate(now_ms(now));
        sqlx::query(
            "INSERT INTO forgs_team (id, org_ns_node_id, name, name_canonical, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(id.to_string())
        .bind(org.to_string())
        .bind(raw_name.trim())
        .bind(&canonical)
        .bind(ts(now)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Rename a team. Its id, memberships and members are kept, so nothing
    /// bound to it changes.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::Name`],
    /// [`StoreError::NameTaken`], or a database error.
    pub async fn rename_team(&self, team: TeamId, raw_name: &str) -> Result<()> {
        let canonical = canonical_team_name(raw_name)?;
        let n = sqlx::query("UPDATE forgs_team SET name = ?2, name_canonical = ?3 WHERE id = ?1")
            .bind(team.to_string())
            .bind(raw_name.trim())
            .bind(&canonical)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Delete a team, every membership it holds and its member list, in one
    /// transaction. The workload tokens minted from members' API keys that
    /// are no longer live are deleted with it. Returns whether it existed.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn delete_team(&self, team: TeamId) -> Result<bool> {
        let team_s = team.to_string();
        let mut tx = self.begin().await?;
        let members = member_ids_tx(&mut tx, &team_s).await?;
        // The trigger drops the team's membership rows.
        let n = sqlx::query("DELETE FROM forgs_team WHERE id = ?1")
            .bind(&team_s)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        for user in &members {
            crate::credentials::purge_dead_key_tokens_for_user_tx(&mut tx, user).await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }

    /// A team by id.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::CorruptRow`].
    pub async fn team(&self, team: TeamId) -> Result<Option<Team>> {
        let row: Option<TeamRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TEAM_COLS} FROM forgs_team t WHERE t.id = ?1"
        )))
        .bind(team.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(team_from_row).transpose()
    }

    /// A team of `org` by name (case-insensitive). An invalid name names no
    /// team.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::CorruptRow`].
    pub async fn team_by_name(&self, org: NsNodeId, name: &str) -> Result<Option<Team>> {
        let Ok(canonical) = canonical_team_name(name) else {
            return Ok(None);
        };
        let row: Option<TeamRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TEAM_COLS} FROM forgs_team t
              WHERE t.org_ns_node_id = ?1 AND lower(t.name_canonical) = lower(?2)"
        )))
        .bind(org.to_string())
        .bind(&canonical)
        .fetch_optional(&self.pool)
        .await?;
        row.map(team_from_row).transpose()
    }

    /// Every team of `org`, by name, with its member count.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::CorruptRow`].
    pub async fn teams_of_org(&self, org: NsNodeId) -> Result<Vec<(Team, u64)>> {
        let rows: Vec<(String, String, String, String, i64, i64)> =
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {TEAM_COLS},
                        (SELECT COUNT(*) FROM forgs_team_member tm WHERE tm.team_id = t.id)
                   FROM forgs_team t WHERE t.org_ns_node_id = ?1 ORDER BY t.name_canonical"
            )))
            .bind(org.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|(id, org, name, canonical, created_at, n)| {
                Ok((
                    team_from_row((id, org, name, canonical, created_at))?,
                    u64::try_from(n).unwrap_or(0),
                ))
            })
            .collect()
    }

    /// The members of `team`, by username.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::CorruptRow`].
    pub async fn team_members(&self, team: TeamId) -> Result<Vec<User>> {
        let rows: Vec<UserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLS} FROM forgs_team_member tm JOIN forgs_user u ON u.id = tm.user_id
              WHERE tm.team_id = ?1 ORDER BY u.username"
        )))
        .bind(team.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(user_from_row).collect()
    }

    /// Add `user` to `team`. Returns whether they were not in it yet.
    ///
    /// # Errors
    ///
    /// [`StoreError::Dangling`] (no such team or user), or a database error.
    pub async fn add_team_member(&self, team: TeamId, user: UserId, now: u64) -> Result<bool> {
        let n = sqlx::query(
            "INSERT OR IGNORE INTO forgs_team_member (team_id, user_id, created_at)
             VALUES (?1, ?2, ?3)",
        )
        .bind(team.to_string())
        .bind(user.to_string())
        .bind(ts(now)?)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// Remove `user` from `team`. Returns whether they were in it.
    ///
    /// In the same transaction, the workload tokens minted from `user`'s API
    /// keys that are no longer live are deleted, as
    /// [`crate::NsScope::remove_member`] does.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn remove_team_member(&self, team: TeamId, user: UserId) -> Result<bool> {
        let user_s = user.to_string();
        let mut tx = self.begin().await?;
        let n = sqlx::query("DELETE FROM forgs_team_member WHERE team_id = ?1 AND user_id = ?2")
            .bind(team.to_string())
            .bind(&user_s)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            crate::credentials::purge_dead_key_tokens_for_user_tx(&mut tx, &user_s).await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }

    /// Every team `user` is in, by org and name.
    ///
    /// **Deliberately unscoped**, like [`Store::memberships_of_user`]: keyed
    /// by the user.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::CorruptRow`].
    pub async fn teams_of_user(&self, user: UserId) -> Result<Vec<Team>> {
        let rows: Vec<TeamRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TEAM_COLS} FROM forgs_team_member tm JOIN forgs_team t ON t.id = tm.team_id
              WHERE tm.user_id = ?1 ORDER BY t.org_ns_node_id, t.name_canonical"
        )))
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(team_from_row).collect()
    }
}
