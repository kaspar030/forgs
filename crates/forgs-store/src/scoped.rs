//! [`NsScope`]: the namespace-scoped handle. Every statement here binds the
//! handle's namespace id, so a query spanning namespaces is not expressible
//! through it.

use forgs::{
    ApiKeyId, GrantId, NsNodeId, Role, SubjectKey, SubjectKind, TeamId, TokenHash, UserId,
};

use crate::credentials::{grant_from_row, GrantDbRow, GrantRow, GRANT_COLS};
use crate::error::{from_ts, parse_id, ts, ts_opt, Result, StoreError};
use crate::users::UserState;
use crate::{now_ms, Store};

/// A [`Store`] handle scoped to exactly one namespace node.
///
/// Tenant isolation is a property of the type, not of reviewer vigilance:
/// every method binds `self.ns` into its statement.
#[derive(Debug, Clone)]
pub struct NsScope<'a> {
    store: &'a Store,
    ns: NsNodeId,
}

/// One member of a namespace (direct membership only: a user, a team, or
/// another subject).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// The member.
    pub subject: SubjectKey,
    /// The member's user id, for user subjects.
    pub user_id: Option<UserId>,
    /// The member's username, for user subjects (display only).
    pub username: Option<String>,
    /// The team id, for team subjects.
    pub team_id: Option<TeamId>,
    /// The team's name, for team subjects (display only).
    pub team_name: Option<String>,
    /// The direct role.
    pub role: Role,
    /// When the membership was created, epoch seconds.
    pub created_at: u64,
}

/// An API key to mint. The secret itself is never passed in: only its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApiKey {
    /// The key's hash.
    pub hash: TokenHash,
    /// What the key is for (app-defined, non-empty).
    pub purpose: String,
    /// A stable identity name that survives rotation. `None` is the only
    /// spelling of "no name"; `Some("")` is refused by the schema.
    pub subject_name: Option<String>,
    /// App-defined JSON payload, opaque to forgs.
    pub payload: Option<String>,
    /// Whether redeeming the key consumes it.
    pub single_use: bool,
    /// Expiry, epoch seconds. Keys minted over an API must expire; that
    /// policy is the route's.
    pub expires: Option<u64>,
    /// The minting user, `None` for a shell-minted key.
    pub created_by: Option<UserId>,
}

/// An API key as an operator sees it. Hash-only: the secret was never
/// stored, so a listing is safe to print, pipe and log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRow {
    /// The key id.
    pub id: ApiKeyId,
    /// The key's hash; a prefix of it is the revocation handle.
    pub key_hash: TokenHash,
    /// What the key is for.
    pub purpose: String,
    /// The identity name, if any.
    pub subject_name: Option<String>,
    /// App payload.
    pub payload: Option<String>,
    /// Whether redeeming consumes it.
    pub single_use: bool,
    /// Expiry, epoch seconds.
    pub expires: Option<u64>,
    /// Who minted it. Load-bearing for creator-or-admin revocation.
    pub created_by: Option<UserId>,
    /// When it was minted.
    pub created_at: u64,
    /// When a single-use key was consumed.
    pub consumed_at: Option<u64>,
}

/// A grant to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrant {
    /// Who receives it.
    pub subject: SubjectKey,
    /// Canonical rendering of the app's selector (evaluation re-parses it, so
    /// storing whatever the user typed would make its meaning depend on
    /// which client wrote it).
    pub selector: String,
    /// Canonical rendering of the app's ops.
    pub ops: String,
    /// Expiry, epoch seconds.
    pub expires: Option<u64>,
    /// The granting user. Load-bearing for creator-or-admin revocation.
    pub created_by: Option<UserId>,
}

/// An audit entry to append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEntry<'a> {
    /// When, epoch seconds.
    pub ts: u64,
    /// Who acted.
    pub subject: Option<&'a SubjectKey>,
    /// A stable action label (`auth.login`, `member.add`).
    pub action: &'a str,
    /// What was acted on.
    pub target: Option<&'a str>,
    /// App JSON detail.
    pub detail: Option<&'a str>,
}

/// An audit row read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    /// Row id (monotonic).
    pub id: i64,
    /// When, epoch seconds.
    pub ts: u64,
    /// The namespace, `None` for events outside any.
    pub ns: Option<NsNodeId>,
    /// Rendered subject key (raw: kept even if it no longer parses).
    pub subject: Option<String>,
    /// Action label.
    pub action: String,
    /// Target.
    pub target: Option<String>,
    /// Detail.
    pub detail: Option<String>,
}

/// Minimum length of a revocation prefix: short enough to type, long enough
/// that a typo does not revoke a neighbour.
pub(crate) const MIN_PREFIX: usize = 8;

type ApiKeyDbRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    bool,
    Option<i64>,
    Option<String>,
    i64,
    Option<i64>,
);

fn api_key_from_row(
    (
        id,
        hash,
        purpose,
        subject_name,
        payload,
        single_use,
        expires,
        created_by,
        created_at,
        consumed_at,
    ): ApiKeyDbRow,
) -> Result<ApiKeyRow> {
    Ok(ApiKeyRow {
        id: parse_id!(ApiKeyId, id)?,
        key_hash: TokenHash::from_hex(hash),
        purpose,
        subject_name,
        payload,
        single_use,
        expires: expires.map(from_ts),
        created_by: created_by.map(|u| parse_id!(UserId, u)).transpose()?,
        created_at: from_ts(created_at),
        consumed_at: consumed_at.map(from_ts),
    })
}

/// Ceilings on **live** (unexpired, unconsumed) API keys for
/// [`NsScope::insert_api_key_capped`]. `None` is no ceiling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApiKeyCap {
    /// Live keys in the namespace, whoever minted them.
    pub per_namespace: Option<u64>,
    /// Live keys in the namespace minted by the new key's creator (ignored
    /// for a shell-minted key).
    pub per_creator: Option<u64>,
}

type MemberDbRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    i64,
);

type AuditDbRow = (
    i64,
    i64,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
);

pub(crate) async fn append_audit(
    store: &Store,
    ns: Option<&str>,
    e: &AuditEntry<'_>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO forgs_audit (ts, ns_node_id, subject, action, target, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(ts(e.ts)?)
    .bind(ns)
    .bind(e.subject.map(ToString::to_string))
    .bind(e.action)
    .bind(e.target)
    .bind(e.detail)
    .execute(store.pool())
    .await?;
    Ok(())
}

impl<'a> NsScope<'a> {
    pub(crate) fn new(store: &'a Store, ns: NsNodeId) -> Self {
        Self { store, ns }
    }

    /// The namespace this handle is scoped to.
    #[must_use]
    pub fn ns(&self) -> NsNodeId {
        self.ns
    }

    fn ns_s(&self) -> String {
        self.ns.to_string()
    }

    fn role_label(&self, role: Role) -> Result<&str> {
        self.store.roles().label(role).ok_or(StoreError::BadRole)
    }

    fn parse_role(&self, label: &str) -> Result<Role> {
        self.store
            .roles()
            .parse(label)
            .ok_or_else(|| crate::error::corrupt("role", label))
    }

    // -----------------------------------------------------------------------
    // Membership
    // -----------------------------------------------------------------------

    /// Add `subject` with `role`, or change its role (direct membership on
    /// this node only).
    ///
    /// A user subject must be `user:<valid id>` of an existing user (the
    /// foreign key gives cascade on user deletion). A team subject must name
    /// an existing team of the org its key names, and this node must be
    /// that org or below it (the team fence).
    ///
    /// # Errors
    ///
    /// [`StoreError::BadRole`], [`StoreError::BadSubject`],
    /// [`StoreError::Dangling`] (no such node, user or team),
    /// [`StoreError::OutsideTeamOrg`], or a database error.
    pub async fn set_member(&self, subject: &SubjectKey, role: Role, now: u64) -> Result<()> {
        let label = self.role_label(role)?;
        let user = Self::member_user(subject)?;
        let mut tx = self.store.begin().await?;
        self.write_member_tx(&mut tx, subject, user, label, now)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The user id a membership row of `subject` carries.
    fn member_user(subject: &SubjectKey) -> Result<Option<UserId>> {
        Ok(match subject.kind() {
            SubjectKind::User => Some(subject.user_id().ok_or(StoreError::BadSubject)?),
            _ => None,
        })
    }

    /// Upsert `subject`'s row inside `tx`, fencing a team subject first.
    async fn write_member_tx(
        &self,
        tx: &mut sqlx::SqliteConnection,
        subject: &SubjectKey,
        user: Option<UserId>,
        label: &str,
        now: u64,
    ) -> Result<()> {
        if subject.kind() == SubjectKind::Team {
            crate::teams::check_team_fence_tx(tx, self.ns, subject).await?;
        }
        sqlx::query(
            "INSERT INTO forgs_membership (ns_node_id, subject, user_id, role, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (ns_node_id, subject) DO UPDATE SET role = excluded.role",
        )
        .bind(self.ns_s())
        .bind(subject.to_string())
        .bind(user.map(|u| u.to_string()))
        .bind(label)
        .bind(ts(now)?)
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    /// After `subject`'s row here was deleted inside `tx`: delete the
    /// workload tokens of every user who may have lost their keys with it
    /// (the user, or every member of the team).
    async fn purge_after_remove_tx(
        tx: &mut sqlx::SqliteConnection,
        subject: &SubjectKey,
    ) -> Result<()> {
        match subject.kind() {
            SubjectKind::User => {
                if let Some(user) = subject.user_id() {
                    crate::credentials::purge_dead_key_tokens_for_user_tx(tx, &user.to_string())
                        .await?;
                }
            }
            SubjectKind::Team => {
                if let Some((_, team)) = subject.team_ids() {
                    crate::teams::purge_team_members_tx(tx, &team.to_string()).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Remove `subject`'s direct membership. Returns whether a row existed.
    ///
    /// For a user subject, in the same transaction, the workload tokens
    /// minted from that user's API keys that are no longer live (the user
    /// has no remaining membership on the key namespace's chain, direct or
    /// through a team) are deleted; for a team subject, those of every
    /// member of the team. The keys themselves stay, inert, and work again if the user
    /// is re-added (see [`Store::consume_api_key`]).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn remove_member(&self, subject: &SubjectKey) -> Result<bool> {
        let mut tx = self.store.begin().await?;
        let n = sqlx::query("DELETE FROM forgs_membership WHERE ns_node_id = ?1 AND subject = ?2")
            .bind(self.ns_s())
            .bind(subject.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            Self::purge_after_remove_tx(&mut tx, subject).await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }

    /// [`NsScope::set_member`] as `actor`, with the last-admin guard, in one
    /// `BEGIN IMMEDIATE` transaction (so concurrent demotions cannot both
    /// pass the check):
    ///
    /// * `actor` must hold at least `min_actor` as its **effective** role
    ///   here (teams included); pass the ladder's highest role for
    ///   "admins only";
    /// * no escalation: an actor below the ladder's highest role cannot grant
    ///   a role above its own, nor change a member whose **direct** role here
    ///   is above its own;
    /// * a personal node's own user cannot be demoted there;
    /// * demoting a direct admin who is an active user is refused when no
    ///   other active user is a direct admin. Only direct user rows count:
    ///   disabled users keep their memberships but administer nothing, and a
    ///   role held through a team never satisfies the guard.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotAdmin`], [`StoreError::Escalation`],
    /// [`StoreError::PersonalOwner`], [`StoreError::LastAdmin`], or those of
    /// [`NsScope::set_member`].
    pub async fn set_member_guarded(
        &self,
        actor: &SubjectKey,
        subject: &SubjectKey,
        role: Role,
        min_actor: Role,
        now: u64,
    ) -> Result<()> {
        let label = self.role_label(role)?;
        let user = Self::member_user(subject)?;
        let mut tx = self.store.begin().await?;
        let actor_role = self.check_actor_tx(&mut tx, actor, min_actor).await?;
        if actor_role < self.store.roles().highest() {
            if role > actor_role {
                return Err(StoreError::Escalation);
            }
            self.check_not_above_tx(&mut tx, subject, actor_role)
                .await?;
        }
        if role != self.store.roles().highest() {
            self.check_demotable_tx(&mut tx, subject).await?;
        }
        self.write_member_tx(&mut tx, subject, user, label, now)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// [`NsScope::remove_member`] as `actor`, with the guard of
    /// [`NsScope::set_member_guarded`] (including the no-escalation rule),
    /// in one transaction. Returns whether a row existed (a missing row is
    /// not an error, as there).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotAdmin`], [`StoreError::Escalation`],
    /// [`StoreError::PersonalOwner`], [`StoreError::LastAdmin`], or a
    /// database error.
    pub async fn remove_member_guarded(
        &self,
        actor: &SubjectKey,
        subject: &SubjectKey,
        min_actor: Role,
    ) -> Result<bool> {
        let mut tx = self.store.begin().await?;
        let actor_role = self.check_actor_tx(&mut tx, actor, min_actor).await?;
        if actor_role < self.store.roles().highest() {
            self.check_not_above_tx(&mut tx, subject, actor_role)
                .await?;
        }
        self.check_demotable_tx(&mut tx, subject).await?;
        let n = sqlx::query("DELETE FROM forgs_membership WHERE ns_node_id = ?1 AND subject = ?2")
            .bind(self.ns_s())
            .bind(subject.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            Self::purge_after_remove_tx(&mut tx, subject).await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }

    /// `actor` holds at least `min` as its effective role here (teams
    /// included), read inside `tx`. Returns that role.
    async fn check_actor_tx(
        &self,
        tx: &mut sqlx::SqliteConnection,
        actor: &SubjectKey,
        min: Role,
    ) -> Result<Role> {
        let chain = self.store.role_chain_on(&mut *tx, self.ns, actor).await?;
        match forgs::authz::effective_role(&chain) {
            Some(r) if r.satisfies(min) => Ok(r),
            _ => Err(StoreError::NotAdmin),
        }
    }

    /// `subject`'s direct role here is not above `actor_role`.
    async fn check_not_above_tx(
        &self,
        tx: &mut sqlx::SqliteConnection,
        subject: &SubjectKey,
        actor_role: Role,
    ) -> Result<()> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT role FROM forgs_membership WHERE ns_node_id = ?1 AND subject = ?2",
        )
        .bind(self.ns_s())
        .bind(subject.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((r,)) = row {
            if self.parse_role(&r)? > actor_role {
                return Err(StoreError::Escalation);
            }
        }
        Ok(())
    }

    /// Removing or demoting `subject` here keeps an active direct admin and
    /// does not evict a personal node's owner.
    async fn check_demotable_tx(
        &self,
        tx: &mut sqlx::SqliteConnection,
        subject: &SubjectKey,
    ) -> Result<()> {
        let ns = self.ns_s();
        let subject_s = subject.to_string();
        let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT m.role, u.state, n.personal_of_user_id
               FROM forgs_membership m
               JOIN forgs_ns_node n ON n.id = m.ns_node_id
               LEFT JOIN forgs_user u ON u.id = m.user_id
              WHERE m.ns_node_id = ?1 AND m.subject = ?2",
        )
        .bind(&ns)
        .bind(&subject_s)
        .fetch_optional(&mut *tx)
        .await?;
        // Not a direct member: nothing to guard.
        let Some((role, state, personal_of)) = row else {
            return Ok(());
        };
        let highest = self.role_label(self.store.roles().highest())?;
        if role == highest && state.as_deref() == Some(UserState::Active.as_str()) {
            self.check_other_active_admin_tx(tx, &ns, highest, &subject_s)
                .await?;
        }
        if let (Some(owner), Some(user)) = (personal_of, subject.user_id()) {
            if owner == user.to_string() {
                return Err(StoreError::PersonalOwner);
            }
        }
        Ok(())
    }

    /// Some active user other than `subject` is a direct admin here. Team
    /// rows carry no `user_id`, so a role held through a team never counts.
    async fn check_other_active_admin_tx(
        &self,
        tx: &mut sqlx::SqliteConnection,
        ns: &str,
        highest: &str,
        subject_s: &str,
    ) -> Result<()> {
        let (others,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM forgs_membership m
               JOIN forgs_user u ON u.id = m.user_id
              WHERE m.ns_node_id = ?1 AND m.role = ?2 AND u.state = ?3 AND m.subject <> ?4",
        )
        .bind(ns)
        .bind(highest)
        .bind(UserState::Active.as_str())
        .bind(subject_s)
        .fetch_one(&mut *tx)
        .await?;
        if others == 0 {
            return Err(StoreError::LastAdmin);
        }
        Ok(())
    }

    /// `subject`'s **direct** role on this node (no inheritance; for that see
    /// [`Store::effective_role`]).
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] for an unknown stored label (fails closed),
    /// or a database error.
    pub async fn member_role(&self, subject: &SubjectKey) -> Result<Option<Role>> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT role FROM forgs_membership WHERE ns_node_id = ?1 AND subject = ?2",
        )
        .bind(self.ns_s())
        .bind(subject.to_string())
        .fetch_optional(self.store.pool())
        .await?;
        row.map(|(r,)| self.parse_role(&r)).transpose()
    }

    /// Every direct member of this node, by subject.
    ///
    /// Unbounded: prefer [`NsScope::list_members_page`] on a request path.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] if a stored subject or role no longer
    /// parses, or a database error.
    pub async fn list_members(&self) -> Result<Vec<MemberRow>> {
        let rows: Vec<MemberDbRow> = sqlx::query_as(
            "SELECT m.subject, m.user_id, u.username, t.name, m.role, m.created_at
               FROM forgs_membership m LEFT JOIN forgs_user u ON u.id = m.user_id
               LEFT JOIN forgs_team t ON m.subject = t.org_ns_node_id || '/team:' || t.id
              WHERE m.ns_node_id = ?1 ORDER BY m.subject",
        )
        .bind(self.ns_s())
        .fetch_all(self.store.pool())
        .await?;
        self.members_from_rows(rows)
    }

    /// One page of this node's direct members, by subject: at most `limit`
    /// members whose rendered subject sorts after `after` (the last subject
    /// of the previous page; `None` for the first page).
    ///
    /// # Errors
    ///
    /// As [`NsScope::list_members`].
    pub async fn list_members_page(
        &self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<MemberRow>> {
        let rows: Vec<MemberDbRow> = sqlx::query_as(
            "SELECT m.subject, m.user_id, u.username, t.name, m.role, m.created_at
               FROM forgs_membership m LEFT JOIN forgs_user u ON u.id = m.user_id
               LEFT JOIN forgs_team t ON m.subject = t.org_ns_node_id || '/team:' || t.id
              WHERE m.ns_node_id = ?1 AND (?2 IS NULL OR m.subject > ?2)
              ORDER BY m.subject LIMIT ?3",
        )
        .bind(self.ns_s())
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(self.store.pool())
        .await?;
        self.members_from_rows(rows)
    }

    fn members_from_rows(&self, rows: Vec<MemberDbRow>) -> Result<Vec<MemberRow>> {
        rows.into_iter()
            .map(|(subject, user, username, team_name, role, created_at)| {
                let key = SubjectKey::parse_with(&subject, self.store.app_subject_kinds())
                    .ok_or_else(|| crate::error::corrupt("subject", &subject))?;
                let team_id = key.team_ids().map(|(_, t)| t);
                Ok(MemberRow {
                    subject: key,
                    user_id: user.map(|u| parse_id!(UserId, u)).transpose()?,
                    username,
                    team_id,
                    team_name,
                    role: self.parse_role(&role)?,
                    created_at: from_ts(created_at),
                })
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // API keys
    // -----------------------------------------------------------------------

    /// Mint an API key in this namespace.
    ///
    /// # Errors
    ///
    /// [`StoreError::Dangling`] (no such node or creator), a CHECK failure
    /// (empty purpose or `subject_name`) as [`StoreError::Db`], or a database
    /// error.
    pub async fn insert_api_key(&self, key: &NewApiKey, now: u64) -> Result<ApiKeyId> {
        self.insert_api_key_capped(key, now, ApiKeyCap::default())
            .await
    }

    /// Mint an API key unless that would exceed `cap`, counting only **live**
    /// keys (not expired, not consumed). The count and the insert share one
    /// `BEGIN IMMEDIATE` transaction, so concurrent mints cannot overshoot.
    ///
    /// # Errors
    ///
    /// [`StoreError::KeyLimit`] at a cap, otherwise as
    /// [`NsScope::insert_api_key`].
    pub async fn insert_api_key_capped(
        &self,
        key: &NewApiKey,
        now: u64,
        cap: ApiKeyCap,
    ) -> Result<ApiKeyId> {
        let id = ApiKeyId::generate(now_ms(now));
        let now_s = ts(now)?;
        let mut tx = self.store.begin().await?;
        if cap != ApiKeyCap::default() {
            self.check_key_cap(&mut tx, key, now_s, cap).await?;
        }
        sqlx::query(
            "INSERT INTO forgs_api_key
                 (id, key_hash, ns_node_id, purpose, subject_name, payload, single_use, expires,
                  created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(id.to_string())
        .bind(key.hash.as_str())
        .bind(self.ns_s())
        .bind(&key.purpose)
        .bind(key.subject_name.as_deref())
        .bind(key.payload.as_deref())
        .bind(key.single_use)
        .bind(ts_opt(key.expires)?)
        .bind(key.created_by.map(|u| u.to_string()))
        .bind(now_s)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    async fn check_key_cap(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
        key: &NewApiKey,
        now_s: i64,
        cap: ApiKeyCap,
    ) -> Result<()> {
        // Both counts in one statement: live keys in the namespace, and
        // those of them minted by this key's creator.
        let (total, mine): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(created_by IS ?3), 0) FROM forgs_api_key
              WHERE ns_node_id = ?1 AND consumed_at IS NULL
                AND (expires IS NULL OR expires > ?2)",
        )
        .bind(self.ns_s())
        .bind(now_s)
        .bind(key.created_by.map(|u| u.to_string()))
        .fetch_one(&mut **tx)
        .await?;
        let at = |n: i64, max: Option<u64>| max.is_some_and(|m| u64::try_from(n).unwrap_or(0) >= m);
        if at(total, cap.per_namespace) || (key.created_by.is_some() && at(mine, cap.per_creator)) {
            return Err(StoreError::KeyLimit);
        }
        Ok(())
    }

    /// One page of this namespace's API keys, newest first: at most `limit`
    /// keys with an id below `before` (the last id of the previous page;
    /// `None` for the first page). Ids embed the mint time, so id order is
    /// mint order.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] or a database error.
    pub async fn list_api_keys_page(
        &self,
        before: Option<ApiKeyId>,
        limit: u32,
    ) -> Result<Vec<ApiKeyRow>> {
        let rows: Vec<ApiKeyDbRow> = sqlx::query_as(
            "SELECT id, key_hash, purpose, subject_name, payload, single_use, expires, created_by,
                    created_at, consumed_at
               FROM forgs_api_key WHERE ns_node_id = ?1 AND (?2 IS NULL OR id < ?2)
              ORDER BY id DESC LIMIT ?3",
        )
        .bind(self.ns_s())
        .bind(before.map(|b| b.to_string()))
        .bind(i64::from(limit))
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter().map(api_key_from_row).collect()
    }

    /// At most `limit` of this namespace's keys whose hash starts with
    /// `prefix` — enough to tell "none", "one" and "ambiguous" apart without
    /// loading the namespace. A malformed prefix matches nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::BadPrefix`], [`StoreError::CorruptRow`] or a database
    /// error.
    pub async fn api_keys_by_prefix(&self, prefix: &str, limit: u32) -> Result<Vec<ApiKeyRow>> {
        if prefix.len() < MIN_PREFIX
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StoreError::BadPrefix);
        }
        let rows: Vec<ApiKeyDbRow> = sqlx::query_as(
            "SELECT id, key_hash, purpose, subject_name, payload, single_use, expires, created_by,
                    created_at, consumed_at
               FROM forgs_api_key
              WHERE ns_node_id = ?1 AND substr(key_hash, 1, length(?2)) = ?2
              ORDER BY id DESC LIMIT ?3",
        )
        .bind(self.ns_s())
        .bind(prefix)
        .bind(i64::from(limit))
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter().map(api_key_from_row).collect()
    }

    /// Every API key of this namespace, newest first.
    ///
    /// Unbounded: prefer [`NsScope::list_api_keys_page`] on a request path.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] or a database error.
    pub async fn list_api_keys(&self) -> Result<Vec<ApiKeyRow>> {
        let rows: Vec<ApiKeyDbRow> = sqlx::query_as(
            "SELECT id, key_hash, purpose, subject_name, payload, single_use, expires, created_by,
                    created_at, consumed_at
               FROM forgs_api_key WHERE ns_node_id = ?1 ORDER BY created_at DESC, id DESC",
        )
        .bind(self.ns_s())
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter().map(api_key_from_row).collect()
    }

    /// Revoke this namespace's keys whose hash starts with `prefix`
    /// (at least 8 lowercase hex characters), returning the hashes deleted.
    ///
    /// The caller should refuse an ambiguous prefix (more than one match)
    /// *before* revoking; [`NsScope::list_api_keys`] gives it what it needs.
    /// Revocation is a `DELETE`: trivially auditable, and there is no
    /// tombstone to forget to check. The workload tokens minted from the
    /// deleted keys are deleted with them, in the same transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::BadPrefix`] or a database error.
    pub async fn delete_api_keys_by_prefix(&self, prefix: &str) -> Result<Vec<TokenHash>> {
        if prefix.len() < MIN_PREFIX
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StoreError::BadPrefix);
        }
        let mut tx = self.store.begin().await?;
        sqlx::query(
            "DELETE FROM forgs_workload_token WHERE api_key_id IN (
                 SELECT id FROM forgs_api_key
                  WHERE ns_node_id = ?1 AND substr(key_hash, 1, length(?2)) = ?2)",
        )
        .bind(self.ns_s())
        .bind(prefix)
        .execute(&mut *tx)
        .await?;
        let rows: Vec<(String,)> = sqlx::query_as(
            "DELETE FROM forgs_api_key WHERE ns_node_id = ?1 AND substr(key_hash, 1, length(?2)) = ?2
             RETURNING key_hash",
        )
        .bind(self.ns_s())
        .bind(prefix)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(h,)| TokenHash::from_hex(h))
            .collect())
    }

    /// Revoke one of this namespace's keys by id. Returns whether it existed
    /// here. The workload tokens minted from it are deleted with it.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn delete_api_key(&self, id: ApiKeyId) -> Result<bool> {
        let mut tx = self.store.begin().await?;
        let n = sqlx::query("DELETE FROM forgs_api_key WHERE ns_node_id = ?1 AND id = ?2")
            .bind(self.ns_s())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            sqlx::query("DELETE FROM forgs_workload_token WHERE api_key_id = ?1")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }

    // -----------------------------------------------------------------------
    // Grants
    //
    // Creation, listing and revocation are namespace-scoped as usual: it is
    // *this* namespace's resources being shared, so its admins own the
    // lifecycle. Only `Store::grants_for_subject` — the read on the receiving
    // side — leaves the scope, for the reason documented there.
    // -----------------------------------------------------------------------

    /// Grant `g` from this namespace.
    ///
    /// # Errors
    ///
    /// [`StoreError::Dangling`] or a database error.
    pub async fn insert_grant(&self, g: &NewGrant, now: u64) -> Result<GrantId> {
        let id = GrantId::generate(now_ms(now));
        self.write_grant(id, g, now, false).await?;
        Ok(id)
    }

    /// Insert grant `id`, or update its selector, ops and expiry if it
    /// exists.
    ///
    /// For credential redemptions that must converge on **one** row however
    /// often they run (a multi-use key redeemed by many runners, with an id
    /// derived deterministically from the key). Separate from
    /// [`NsScope::insert_grant`] on purpose: a human-created grant colliding
    /// on id is a bug worth failing on.
    ///
    /// The update only applies to a row of **this** namespace and the same
    /// subject: an id owned by another namespace or subject is
    /// [`StoreError::GrantConflict`], never taken over.
    ///
    /// # Errors
    ///
    /// [`StoreError::GrantConflict`], [`StoreError::Dangling`], or a
    /// database error.
    pub async fn upsert_grant(&self, id: GrantId, g: &NewGrant, now: u64) -> Result<()> {
        self.write_grant(id, g, now, true).await
    }

    async fn write_grant(&self, id: GrantId, g: &NewGrant, now: u64, upsert: bool) -> Result<()> {
        let sql = if upsert {
            "INSERT INTO forgs_grant (id, ns_node_id, subject, selector, ops, expires, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (id) DO UPDATE SET
                 selector = excluded.selector, ops = excluded.ops, expires = excluded.expires
               WHERE forgs_grant.ns_node_id = excluded.ns_node_id
                 AND forgs_grant.subject = excluded.subject"
        } else {
            "INSERT INTO forgs_grant (id, ns_node_id, subject, selector, ops, expires, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        };
        let n = sqlx::query(sql)
            .bind(id.to_string())
            .bind(self.ns_s())
            .bind(g.subject.to_string())
            .bind(&g.selector)
            .bind(&g.ops)
            .bind(ts_opt(g.expires)?)
            .bind(g.created_by.map(|u| u.to_string()))
            .bind(ts(now)?)
            .execute(self.store.pool())
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::GrantConflict);
        }
        Ok(())
    }

    /// Every grant this namespace issued, newest first (expired included, so
    /// they can be seen and revoked).
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] or a database error.
    pub async fn list_grants(&self) -> Result<Vec<GrantRow>> {
        let rows: Vec<GrantDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {GRANT_COLS} FROM forgs_grant WHERE ns_node_id = ?1 ORDER BY created_at DESC, id DESC"
        )))
        .bind(self.ns_s())
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter().map(grant_from_row).collect()
    }

    /// Revoke one of this namespace's grants, returning it if it existed
    /// here (the caller needs the subject and selector to tear down what the
    /// grantee still holds).
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptRow`] or a database error.
    pub async fn delete_grant(&self, id: GrantId) -> Result<Option<GrantRow>> {
        let row: Option<GrantDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "DELETE FROM forgs_grant WHERE ns_node_id = ?1 AND id = ?2 RETURNING {GRANT_COLS}"
        )))
        .bind(self.ns_s())
        .bind(id.to_string())
        .fetch_optional(self.store.pool())
        .await?;
        row.map(grant_from_row).transpose()
    }

    /// Revoke this namespace's grants whose id starts with `prefix` (at
    /// least 8 Crockford base32 characters, case-insensitive), returning the
    /// rows deleted. As for keys, refuse an ambiguous prefix first.
    ///
    /// # Errors
    ///
    /// [`StoreError::BadPrefix`], [`StoreError::CorruptRow`], or a database
    /// error.
    pub async fn delete_grants_by_prefix(&self, prefix: &str) -> Result<Vec<GrantRow>> {
        let prefix = prefix.to_ascii_uppercase();
        if prefix.len() < MIN_PREFIX
            || !prefix.bytes().all(|b| {
                b.is_ascii_digit()
                    || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
            })
        {
            return Err(StoreError::BadPrefix);
        }
        let rows: Vec<GrantDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "DELETE FROM forgs_grant WHERE ns_node_id = ?1 AND substr(id, 1, length(?2)) = ?2
             RETURNING {GRANT_COLS}"
        )))
        .bind(self.ns_s())
        .bind(&prefix)
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter().map(grant_from_row).collect()
    }

    // -----------------------------------------------------------------------
    // Audit
    // -----------------------------------------------------------------------

    /// Append an audit entry in this namespace.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn append_audit(&self, entry: &AuditEntry<'_>) -> Result<()> {
        append_audit(self.store, Some(&self.ns_s()), entry).await
    }

    /// This namespace's most recent audit rows, newest first.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn recent_audit(&self, limit: u32) -> Result<Vec<AuditRow>> {
        let rows: Vec<AuditDbRow> = sqlx::query_as(
            "SELECT id, ts, ns_node_id, subject, action, target, detail FROM forgs_audit
                  WHERE ns_node_id = ?1 ORDER BY id DESC LIMIT ?2",
        )
        .bind(self.ns_s())
        .bind(i64::from(limit))
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter()
            .map(|(id, t, ns, subject, action, target, detail)| {
                Ok(AuditRow {
                    id,
                    ts: from_ts(t),
                    ns: ns.map(|n| parse_id!(NsNodeId, n)).transpose()?,
                    subject,
                    action,
                    target,
                    detail,
                })
            })
            .collect()
    }
}

impl Store {
    /// Append an audit entry **outside any namespace** (a login, a signup).
    /// Deliberately unscoped: these events precede any namespace choice.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn append_audit(&self, entry: &AuditEntry<'_>) -> Result<()> {
        append_audit(self, None, entry).await
    }
}
