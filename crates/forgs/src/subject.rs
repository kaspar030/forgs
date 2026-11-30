//! The authenticated caller: [`Subject`] and its stable identity [`SubjectKey`].
//!
//! Every authentication path — user session, workload token, app kinds such as
//! fleet's node token — resolves to this one shape, so authorization is a
//! single mechanism.
//!
//! # Rendering
//!
//! A [`SubjectKey`] renders as `[<ns>/]<kind>:<id>`:
//!
//! * `user:01J…` — a user, by immutable [`UserId`];
//! * `gha/workload:id:<owner_id>/<repo_id>` — a GitHub Actions workload,
//!   keyed on GitHub's immutable numeric ids. The `gha` namespace slot is a
//!   per-issuer label, not a namespace node;
//! * `01J…/workload:agent:builder` — a named API-key identity, scoped by the
//!   id of the namespace node that minted it;
//! * `01J…/team:01J…` — a team, by immutable [`TeamId`], scoped by the id of
//!   the org (root namespace node) that owns it.
//!
//! [`SubjectKey::parse`] splits at the first `/` **only when it comes before
//! the first `:`**, then at the first `:`. So ids may themselves contain `/`
//! and `:` (a repo, `agent:<name>`) and still round-trip, while a namespace
//! can contain neither.
//!
//! The namespace slot is optional (a user is not addressed "in their personal
//! namespace"). A team is the one group subject: its members inherit
//! whatever the team holds (docs/design.md §2).

use std::fmt;

use crate::ids::{NsNodeId, TeamId, UserId};

/// Which authentication path produced a [`Subject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SubjectKind {
    /// A human, authenticated by a user session.
    User,
    /// A CI workload, authenticated by an exchanged workload token.
    Workload,
    /// A team of users inside one org: `<org id>/team:<team id>`. Its
    /// members inherit every role the team holds.
    Team,
    /// An app-defined kind (fleet: `node`). The label must be `[a-z_]+` and
    /// not `user`, `workload` or `team`; see [`SubjectKind::app`].
    App(&'static str),
}

impl SubjectKind {
    /// Build an app kind, validating its label.
    ///
    /// Returns `None` for an empty label, one outside `[a-z_]`, or one that
    /// shadows a core kind.
    #[must_use]
    pub fn app(label: &'static str) -> Option<Self> {
        valid_app_label(label).then_some(SubjectKind::App(label))
    }

    /// The label this kind renders as.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKind::User => "user",
            SubjectKind::Workload => "workload",
            SubjectKind::Team => "team",
            SubjectKind::App(label) => label,
        }
    }
}

fn valid_app_label(label: &str) -> bool {
    !label.is_empty()
        && label.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && label != "user"
        && label != "workload"
        && label != "team"
}

impl fmt::Display for SubjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The stable identity of a [`Subject`], used for equality wherever ownership
/// matters (grant subjects, membership, audit rows).
///
/// Build it with the constructors ([`SubjectKey::user`],
/// [`workload_subject_key`], [`agent_subject_key`], [`SubjectKey::new`]) or
/// [`SubjectKey::parse`]; the fields are private so a key cannot be assembled
/// in a shape that would not round-trip.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubjectKey {
    ns: Option<String>,
    kind: SubjectKind,
    id: String,
}

impl SubjectKey {
    /// A user's key: `user:<ulid>`.
    #[must_use]
    pub fn user(id: UserId) -> Self {
        Self {
            ns: None,
            kind: SubjectKind::User,
            id: id.to_string(),
        }
    }

    /// A team's key: `<org>/team:<team>`.
    #[must_use]
    pub fn team(org: NsNodeId, team: TeamId) -> Self {
        Self {
            ns: Some(org.to_string()),
            kind: SubjectKind::Team,
            id: team.to_string(),
        }
    }

    /// The org and team ids, if this is a team key.
    #[must_use]
    pub fn team_ids(&self) -> Option<(NsNodeId, TeamId)> {
        if self.kind != SubjectKind::Team {
            return None;
        }
        let org = NsNodeId::parse(self.ns.as_deref()?).ok()?;
        let team = TeamId::parse(&self.id).ok()?;
        Some((org, team))
    }

    /// A key from parts.
    ///
    /// Returns `None` if the parts would not round-trip through
    /// [`SubjectKey::parse`]: an empty namespace or id, a namespace containing
    /// `/` or `:`, an app kind with an invalid label, an id with a newline,
    /// or a team key whose namespace and id are not a node id and a team id.
    #[must_use]
    pub fn new(ns: Option<&str>, kind: SubjectKind, id: &str) -> Option<Self> {
        if kind == SubjectKind::Team {
            let org = NsNodeId::parse(ns?).ok()?;
            let team = TeamId::parse(id).ok()?;
            return Some(Self::team(org, team));
        }
        if let Some(ns) = ns {
            if ns.is_empty() || ns.contains(['/', ':']) || has_control(ns) {
                return None;
            }
        }
        if let SubjectKind::App(label) = kind {
            if !valid_app_label(label) {
                return None;
            }
        }
        if id.is_empty() || has_control(id) {
            return None;
        }
        Some(Self {
            ns: ns.map(str::to_owned),
            kind,
            id: id.to_owned(),
        })
    }

    /// The namespace slot, if any (`gha`, or a namespace node id).
    #[must_use]
    pub fn ns(&self) -> Option<&str> {
        self.ns.as_deref()
    }

    /// The kind.
    #[must_use]
    pub fn kind(&self) -> SubjectKind {
        self.kind
    }

    /// The id, unique within `(ns, kind)`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The user id, if this is a user key.
    #[must_use]
    pub fn user_id(&self) -> Option<UserId> {
        match (self.kind, &self.ns) {
            (SubjectKind::User, None) => UserId::parse(&self.id).ok(),
            _ => None,
        }
    }

    /// Parse a rendered subject key, recognising only the core kinds.
    ///
    /// See [`SubjectKey::parse_with`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::parse_with(s, &[])
    }

    /// Parse a rendered subject key (`[<ns>/]<kind>:<id>`), also recognising
    /// the app kinds labelled in `app_kinds`.
    ///
    /// The inverse of [`fmt::Display`], used to read back the subject column
    /// of a grant or membership row. Returns `None` on any shape or kind it
    /// does not recognise — a grant whose subject will not parse must be
    /// dropped closed, never widened into a match-anything.
    ///
    /// # Canonical form
    ///
    /// Grants and memberships match on the **whole rendered key**, so two
    /// spellings of one identity would silently never match (security audit
    /// 2026-10, AN-8). `parse` therefore returns the canonical key, the one
    /// the constructors build, or refuses:
    ///
    /// * a namespace slot or `user:` id that parses as an id is re-rendered
    ///   in canonical (upper) case — `user:01j…` becomes `user:01J…`;
    /// * `workload:id:<owner>/<repo>` ids must pass [`normalise_github_id`]
    ///   (`id:01/2` is refused, not repaired);
    /// * `workload:key:<id>` must carry an id, re-rendered canonically;
    /// * `workload:agent:<name>` must pass [`normalise_service_name`] and is
    ///   lowercased;
    /// * `<org>/team:<team>` must carry a node id and a team id, both
    ///   re-rendered canonically;
    /// * any other workload id that is an `owner/name` repo (the legacy
    ///   name-keyed shape) is lowercased, as [`normalise_repo`] does.
    ///
    /// Other ids are opaque and kept as given.
    #[must_use]
    pub fn parse_with(s: &str, app_kinds: &[&'static str]) -> Option<Self> {
        Self::parse_raw(s, app_kinds)?.canonicalised()
    }

    fn canonicalised(mut self) -> Option<Self> {
        if let Some(ns) = &self.ns {
            if let Ok(id) = NsNodeId::parse(ns) {
                self.ns = Some(id.to_string());
            }
        }
        match self.kind {
            SubjectKind::User => {
                if let Ok(id) = UserId::parse(&self.id) {
                    self.id = id.to_string();
                }
            }
            SubjectKind::Workload => {
                self.id = canonical_workload_id(&self.id)?;
            }
            SubjectKind::Team => {
                let (org, team) = self.team_ids()?;
                return Some(Self::team(org, team));
            }
            SubjectKind::App(_) => {}
        }
        Some(self)
    }

    fn parse_raw(s: &str, app_kinds: &[&'static str]) -> Option<Self> {
        let colon = s.find(':')?;
        let (ns, rest) = match s.find('/') {
            Some(slash) if slash < colon => (Some(&s[..slash]), &s[slash + 1..]),
            _ => (None, s),
        };
        let (kind, id) = rest.split_once(':')?;
        let kind = match kind {
            "user" => SubjectKind::User,
            "workload" => SubjectKind::Workload,
            "team" => SubjectKind::Team,
            // Core labels are matched above, so an `app_kinds` entry
            // spelling one (`team`) can never shadow it.
            other => SubjectKind::App(
                app_kinds
                    .iter()
                    .copied()
                    .find(|k| *k == other && valid_app_label(k))?,
            ),
        };
        Self::new(ns, kind, id)
    }
}

/// The canonical spelling of a workload subject id (see
/// [`SubjectKey::parse_with`]), or `None` if a known form is malformed.
fn canonical_workload_id(id: &str) -> Option<String> {
    if let Some(ids) = id.strip_prefix("id:") {
        let (owner, repo) = ids.split_once('/')?;
        let owner = normalise_github_id(owner)?;
        let repo = normalise_github_id(repo)?;
        return Some(format!("id:{owner}/{repo}"));
    }
    if let Some(key) = id.strip_prefix("key:") {
        let key = crate::ids::ApiKeyId::parse(key).ok()?;
        return Some(format!("key:{key}"));
    }
    if let Some(name) = id.strip_prefix("agent:") {
        // No trimming here: a padded name is not a spelling of the name.
        if name.trim() != name {
            return None;
        }
        return Some(format!("agent:{}", normalise_service_name(name)?));
    }
    if !id.contains(':') && id.trim() == id {
        if let Some(repo) = normalise_repo(id) {
            return Some(repo);
        }
    }
    Some(id.to_owned())
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

impl fmt::Display for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ns) = &self.ns {
            write!(f, "{ns}/")?;
        }
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// An authenticated caller, resolved identically no matter how it proved
/// itself.
///
/// A `Subject` is deliberately **not** constructible from a bare string (no
/// `Default`, no `From<String>`): it is minted at the server's single
/// resolution seam from a verified credential.
///
/// `acting_in` is the namespace the *request* targets. A session is not
/// bound to a namespace (docs/design.md §3): the request names its
/// target and authz checks membership there. It is a claim to be checked,
/// never a grant of anything.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    key: SubjectKey,
    acting_in: Option<NsNodeId>,
}

impl Subject {
    /// A subject acting in no particular namespace.
    #[must_use]
    pub fn new(key: SubjectKey) -> Self {
        Self {
            key,
            acting_in: None,
        }
    }

    /// The same subject, targeting `ns`.
    #[must_use]
    pub fn acting_in(self, ns: NsNodeId) -> Self {
        Self {
            acting_in: Some(ns),
            ..self
        }
    }

    /// This subject's stable identity.
    #[must_use]
    pub fn key(&self) -> &SubjectKey {
        &self.key
    }

    /// The namespace the request targets, if any.
    #[must_use]
    pub fn target(&self) -> Option<NsNodeId> {
        self.acting_in
    }

    /// The kind.
    #[must_use]
    pub fn kind(&self) -> SubjectKind {
        self.key.kind
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.key, f)
    }
}

/// The default issuer label (namespace slot) of a GitHub Actions workload
/// subject: the one github.com tokens are keyed under.
///
/// A workload token proves "a job in repo `<repository_id>`", and that fact is
/// **namespace-independent**: the same repo may be granted access by several
/// namespaces, and belongs to none of them. So the subject key is
/// `<issuer label>/workload:id:<owner_id>/<repo_id>` — the label occupies the
/// namespace slot, and there is no namespace node it is scoped to.
///
/// # Why an issuer label
///
/// Each configured workload issuer (github.com, a GHES instance, an enterprise
/// custom issuer) has its **own** label ([`valid_workload_ns`]). The same ids
/// minted by two different issuers are two different identities: GHES ids are
/// a separate counter, so `id:1/2` on GHES is unrelated to `id:1/2` on
/// github.com. Keying both under one label would let one issuer's repo inherit
/// the other's grants.
///
/// # Why ids, not names
///
/// GitHub owner and repo names are reassignable: after a rename, transfer or
/// deletion, anyone can register the freed name and mint tokens for it. A
/// subject keyed on the name would silently hand the old repo's grants to the
/// newcomer — the same reason user identities are keyed on immutable ids
/// (docs/design.md §4). `repository_id` and `repository_owner_id` never get
/// reused, so a recreated repo is a new subject and matches no grant, while a
/// renamed one keeps its grants. The name is recorded for display and audit
/// only.
///
/// Two properties keep the label slot from colliding with anything:
///
/// * namespace-scoped subject keys carry a node **id** (an uppercase ULID),
///   which can never equal a label (lowercase only, see
///   [`valid_workload_ns`]);
/// * a grant is matched on the **whole rendered key**, so even a hypothetical
///   `gha/user:x` could not be reached by a workload token, which always
///   renders `<label>/workload:id:…`.
pub const WORKLOAD_NS_GHA: &str = "gha";

/// Validate and normalise a GitHub `owner/name` repository string.
///
/// The name is **display and audit only** — it is never part of a workload
/// subject (see [`WORKLOAD_NS_GHA`] for why). It is still validated so a
/// claim cannot write arbitrary text into audit rows, and lowercased so the
/// same repo always reads the same.
///
/// Returns the **lowercased** repo, or `None` if it is not exactly one
/// `owner/name` pair over a conservative charset (`[A-Za-z0-9._-]`).
///
/// GitHub repository names are case-*preserving* but case-*insensitive*, so
/// `Ariel-OS/ariel-os` and `ariel-os/ariel-os` are the same repo; lowercasing
/// keeps one spelling in logs. The charset (`[A-Za-z0-9._-]`, one `/`) bounds
/// what a token claim can write into an audit detail.
#[must_use]
pub fn normalise_repo(repo: &str) -> Option<String> {
    let repo = repo.trim();
    let (owner, name) = repo.split_once('/')?;
    if owner.is_empty() || name.is_empty() {
        return None;
    }
    // 39 is GitHub's owner limit and 100 its repo-name limit; the cap is here
    // to bound what a claim can write into a subject id, not to mirror GitHub
    // exactly.
    if owner.len() > 64 || name.len() > 128 {
        return None;
    }
    let ok = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    };
    if !ok(owner) || !ok(name) {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    ))
}

/// Longest accepted issuer label (see [`valid_workload_ns`]).
pub const MAX_WORKLOAD_NS_LEN: usize = 32;

/// Whether `label` is a valid workload issuer label (the namespace slot of a
/// workload subject, e.g. [`WORKLOAD_NS_GHA`]).
///
/// 1–[`MAX_WORKLOAD_NS_LEN`] characters over `[a-z0-9-]`, starting with
/// `[a-z]`, and not id-shaped ([`crate::ids::is_id_shaped`]). So a label
/// can never equal (or be canonicalised into) a namespace-node id, and excluding `/` and `:` keeps the
/// rendered key round-tripping through [`SubjectKey::parse`].
#[must_use]
pub fn valid_workload_ns(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_WORKLOAD_NS_LEN
        && label.starts_with(|c: char| c.is_ascii_lowercase())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !crate::ids::is_id_shaped(label)
}

/// Validate and canonicalise a GitHub numeric id (`repository_id`,
/// `repository_owner_id`).
///
/// Returns the id unchanged, or `None` unless it is 1–20 ASCII digits with no
/// leading zero that fits a `u64`. Strict on purpose: `"01"` and `"1"` must
/// never be two spellings of one identity, and nothing is repaired (no
/// trimming, no sign).
#[must_use]
pub fn normalise_github_id(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    if s == "0" {
        return None;
    }
    s.parse::<u64>().ok().map(|n| n.to_string())
}

/// The [`SubjectKey`] a GitHub Actions job authenticates as:
/// `<ns>/workload:id:<owner_id>/<repo_id>`.
///
/// `ns` is the issuer's label ([`valid_workload_ns`]; [`WORKLOAD_NS_GHA`] for
/// github.com), and the ids are the token's `repository_owner_id` and
/// `repository_id`. Returns `None` if the label or either id is invalid
/// ([`normalise_github_id`]).
///
/// The **only** place the `id:` prefix is spelled, so the grant-creation path
/// and the token-exchange path cannot produce two different spellings of the
/// same identity. Repo **names** are deliberately not accepted: see
/// [`WORKLOAD_NS_GHA`].
#[must_use]
pub fn workload_subject_key(ns: &str, owner_id: &str, repo_id: &str) -> Option<SubjectKey> {
    if !valid_workload_ns(ns) {
        return None;
    }
    let owner_id = normalise_github_id(owner_id)?;
    let repo_id = normalise_github_id(repo_id)?;
    Some(SubjectKey {
        ns: Some(ns.to_owned()),
        kind: SubjectKind::Workload,
        id: format!("id:{owner_id}/{repo_id}"),
    })
}

/// Length cap on a service (API-key identity) name.
///
/// Bounds what an operator-chosen string can write into a subject id, in the
/// same spirit as [`normalise_repo`]'s owner/name caps. 64 characters is far
/// more than a readable agent name needs and far less than anything that could
/// make a rendered key unwieldy in a terminal, a log line or an audit row.
pub const MAX_SERVICE_NAME_LEN: usize = 64;

/// Validate and normalise a service name (fleet's `auth-key create --as
/// <name>`).
///
/// Returns the **lowercased** name, or `None` if it is not a non-empty string
/// of at most [`MAX_SERVICE_NAME_LEN`] characters over `[a-z0-9._-]` starting
/// with `[a-z0-9]`. Never repairs: a name that does not pass is refused at mint
/// time rather than silently becoming a different identity.
///
/// # Why each rule exists
///
/// * **Lowercasing.** An identity is a name an operator retypes months later
///   when rotating the credential. `Builder` and `builder` producing two
///   subjects would silently fork the audit trail — exactly the bug named
///   identities exist to remove. Normalising in one function is what stops
///   the mint path and the redemption path from disagreeing.
/// * **The charset.** The name is rendered into `<ns>/workload:agent:<name>`.
///   Excluding `:` makes it structurally impossible to spell another id form
///   (`key:<hash8>`) or introduce a second separator. Excluding `/` makes it
///   impossible to be mistaken for a `gha/workload:id:<owner>/<repo>` repo
///   subject.
/// * **The first character.** A leading `-` reads as a flag in every message,
///   shell recipe and CLI example that quotes the name, and a leading `.`
///   invites `.` or `..`, which look like paths.
///
/// The name is **namespace-scoped**: the subject carries the namespace, so two
/// tenants may each have a `builder` without collision.
#[must_use]
pub fn normalise_service_name(name: &str) -> Option<String> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > MAX_SERVICE_NAME_LEN {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return None;
    }
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(name)
}

/// The [`SubjectKey`] an API key minted with a service name speaks as:
/// `<ns id>/workload:agent:<name>`.
///
/// `name` must already have passed [`normalise_service_name`]. The **only**
/// place the `agent:` prefix is spelled, for the reason
/// [`workload_subject_key`]'s doc gives: two spellings of one identity is the
/// failure mode.
///
/// Namespace-scoped, so it can never collide with a
/// `gha/workload:id:<owner>/<repo>` repo subject, and — because the charset excludes `:` — never with another
/// id spelling either.
#[must_use]
pub fn agent_subject_key(ns: &NsNodeId, name: &str) -> SubjectKey {
    SubjectKey {
        ns: Some(ns.to_string()),
        kind: SubjectKind::Workload,
        id: format!("agent:{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_key_renders_without_namespace() {
        let id = UserId::from_parts(1, 2);
        let key = SubjectKey::user(id);
        assert_eq!(key.to_string(), format!("user:{id}"));
        assert_eq!(SubjectKey::parse(&key.to_string()), Some(key.clone()));
        assert_eq!(key.user_id(), Some(id));
        assert_eq!(key.ns(), None);
    }

    #[test]
    fn app_kinds_parse_only_when_known() {
        let node = SubjectKind::app("node").unwrap();
        let key = SubjectKey::new(Some("ns1"), node, "rpi-1").unwrap();
        assert_eq!(key.to_string(), "ns1/node:rpi-1");
        assert_eq!(SubjectKey::parse(&key.to_string()), None);
        assert_eq!(
            SubjectKey::parse_with(&key.to_string(), &["node"]),
            Some(key)
        );
        assert_eq!(SubjectKind::app("user"), None);
        assert_eq!(SubjectKind::app("workload"), None);
        assert_eq!(SubjectKind::app("No"), None);
        assert_eq!(SubjectKind::app(""), None);
    }

    /// An id containing `:` still parses: the split is at the *first* colon
    /// after the namespace, and ids are opaque.
    #[test]
    fn parse_splits_at_the_first_separators() {
        let k = SubjectKey::parse("acme/user:gh-1:2").unwrap();
        assert_eq!(k.id(), "gh-1:2");
        assert_eq!(k.ns(), Some("acme"));
        // A `/` after the first `:` belongs to the id, not the namespace.
        let k = SubjectKey::parse("workload:a/b").unwrap();
        assert_eq!(k.ns(), None);
        assert_eq!(k.id(), "a/b");
    }

    #[test]
    fn malformed_subject_keys_are_rejected_not_guessed() {
        for bad in [
            "acme/user",
            "acme/root:alice",
            "/user:alice",
            "acme/user:",
            "user:",
            "alice",
            "",
            "a/b/user:x",
            "user:a\nb",
            "node:x",
        ] {
            assert_eq!(SubjectKey::parse(bad), None, "{bad:?} should not parse");
        }
    }

    #[test]
    fn new_rejects_shapes_that_would_not_round_trip() {
        assert!(SubjectKey::new(Some("a/b"), SubjectKind::User, "x").is_none());
        assert!(SubjectKey::new(Some("a:b"), SubjectKind::User, "x").is_none());
        assert!(SubjectKey::new(Some(""), SubjectKind::User, "x").is_none());
        assert!(SubjectKey::new(None, SubjectKind::User, "").is_none());
        assert!(SubjectKey::new(None, SubjectKind::App("Bad"), "x").is_none());
    }

    /// AN-8: `parse` returns the canonical key or nothing, so a key built
    /// from admin input equals the one the token paths build.
    #[test]
    fn parse_canonicalises_or_refuses() {
        let user = UserId::from_parts(1, 2);
        let lower = format!("user:{}", user.to_string().to_ascii_lowercase());
        assert_eq!(SubjectKey::parse(&lower), Some(SubjectKey::user(user)));
        let ns = NsNodeId::from_parts(3, 4);
        let agent = format!(
            "{}/workload:agent:Builder",
            ns.to_string().to_ascii_lowercase()
        );
        assert_eq!(
            SubjectKey::parse(&agent),
            Some(agent_subject_key(&ns, "builder"))
        );
        let key = crate::ids::ApiKeyId::from_parts(5, 6);
        let k = SubjectKey::parse(&format!(
            "{ns}/workload:key:{}",
            key.to_string().to_ascii_lowercase()
        ))
        .unwrap();
        assert_eq!(k.id(), format!("key:{key}"));
        assert_eq!(
            SubjectKey::parse("gha/workload:Octo/Widgets").unwrap().id(),
            "octo/widgets"
        );
        for bad in [
            "gha/workload:id:01/2",
            "gha/workload:id:1/x",
            "gha/workload:id:1",
            "x/workload:key:nope",
            "x/workload:agent:a b",
            "x/workload:agent: a",
            "x/workload:agent:a/b",
        ] {
            assert_eq!(SubjectKey::parse(bad), None, "{bad:?}");
        }
        // Opaque ids are kept as given.
        assert_eq!(SubjectKey::parse("user:Gh-1").unwrap().id(), "Gh-1");
        // Canonical keys are fixed points.
        for k in [
            SubjectKey::user(user),
            agent_subject_key(&ns, "ci-2"),
            workload_subject_key("gha", "1", "2").unwrap(),
        ] {
            assert_eq!(SubjectKey::parse(&k.to_string()), Some(k));
        }
    }

    #[test]
    fn team_keys_round_trip_and_canonicalise() {
        let org = NsNodeId::from_parts(1, 2);
        let team = TeamId::from_parts(3, 4);
        let key = SubjectKey::team(org, team);
        assert_eq!(key.to_string(), format!("{org}/team:{team}"));
        assert_eq!(key.kind(), SubjectKind::Team);
        assert_eq!(SubjectKey::parse(&key.to_string()), Some(key.clone()));
        assert_eq!(key.team_ids(), Some((org, team)));
        assert_eq!(key.user_id(), None);
        let lower = key.to_string().to_ascii_lowercase();
        assert_eq!(SubjectKey::parse(&lower), Some(key.clone()));
        for bad in [
            format!("team:{team}"),
            format!("acme/team:{team}"),
            format!("{org}/team:core"),
            format!("{org}/team:"),
        ] {
            assert_eq!(SubjectKey::parse(&bad), None, "{bad:?}");
        }
        assert!(SubjectKey::new(None, SubjectKind::Team, &team.to_string()).is_none());
        assert_eq!(SubjectKind::app("team"), None);
        assert!(SubjectKey::new(Some("x"), SubjectKind::App("team"), "y").is_none());
        // `team` in app_kinds never shadows the core kind.
        assert_eq!(SubjectKey::parse_with("x/team:y", &["team"]), None);
        assert_eq!(
            SubjectKey::parse_with(&key.to_string(), &["node"]),
            Some(key)
        );
    }

    #[test]
    fn subject_key_excludes_acting_in() {
        let key = SubjectKey::user(UserId::from_parts(1, 1));
        let a = Subject::new(key.clone());
        let b = Subject::new(key).acting_in(NsNodeId::from_parts(2, 2));
        assert_ne!(a, b);
        assert_eq!(a.key(), b.key());
        assert_eq!(b.target(), Some(NsNodeId::from_parts(2, 2)));
        assert_eq!(a.kind(), SubjectKind::User);
    }

    /// The workload subject shape, and the property that makes it work: an id
    /// containing `:` and `/` round-trips through `SubjectKey::parse`.
    #[test]
    fn a_workload_subject_key_round_trips_through_parse() {
        let key = workload_subject_key(WORKLOAD_NS_GHA, "12345", "67890").unwrap();
        assert_eq!(key.to_string(), "gha/workload:id:12345/67890");
        assert_eq!(SubjectKey::parse(&key.to_string()), Some(key.clone()));
        assert_eq!(key.ns(), Some(WORKLOAD_NS_GHA));
        assert_eq!(key.kind(), SubjectKind::Workload);
        assert_eq!(key.id(), "id:12345/67890");
    }

    /// Two issuers' labels give two subjects for the same ids.
    #[test]
    fn issuer_labels_namespace_workload_subjects() {
        let a = workload_subject_key("gha", "1", "2").unwrap();
        let b = workload_subject_key("ghes-corp", "1", "2").unwrap();
        assert_ne!(a, b);
        assert_eq!(b.to_string(), "ghes-corp/workload:id:1/2");
        assert_eq!(SubjectKey::parse(&b.to_string()), Some(b));
    }

    #[test]
    fn github_ids_are_validated_strictly() {
        assert_eq!(normalise_github_id("1").as_deref(), Some("1"));
        assert_eq!(
            normalise_github_id("18446744073709551615").as_deref(),
            Some("18446744073709551615")
        );
        for bad in [
            "",
            "0",
            "01",
            "-1",
            "+1",
            "1a",
            " 1",
            "1 ",
            "18446744073709551616",
            "123456789012345678901",
            "1/2",
        ] {
            assert_eq!(normalise_github_id(bad), None, "{bad:?}");
        }
        assert!(workload_subject_key("gha", "01", "2").is_none());
        assert!(workload_subject_key("gha", "1", "").is_none());
    }

    #[test]
    fn workload_ns_labels_are_validated() {
        for good in ["gha", "ghes-corp", "a", "g2"] {
            assert!(valid_workload_ns(good), "{good:?}");
        }
        assert!(valid_workload_ns(&"a".repeat(MAX_WORKLOAD_NS_LEN)));
        for bad in [
            "",
            "GHA",
            "a/b",
            "a:b",
            "a b",
            "-gha",
            "1gha",
            "01J0000000000000000000000A",
            "abcdefghjkmnpqrstvwxyz0123",
        ] {
            assert!(!valid_workload_ns(bad), "{bad:?}");
            assert!(workload_subject_key(bad, "1", "2").is_none());
        }
        assert!(!valid_workload_ns(&"a".repeat(MAX_WORKLOAD_NS_LEN + 1)));
    }

    /// The display name is lowercased and validated.
    #[test]
    fn repo_normalisation_lowercases_and_validates() {
        assert_eq!(
            normalise_repo("Ariel-OS/Ariel-OS").as_deref(),
            Some("ariel-os/ariel-os")
        );
        assert_eq!(normalise_repo("  a/b ").as_deref(), Some("a/b"));
        assert_eq!(
            normalise_repo("a_b.c/d-e.f").as_deref(),
            Some("a_b.c/d-e.f")
        );
        for bad in [
            "",
            "owner",
            "owner/",
            "/name",
            // A second slash, or a colon, would let a repo name impersonate
            // another subject shape once it is rendered into a subject key.
            "owner/name/extra",
            "own:er/name",
            "owner/na:me",
            "owner/na me",
            "owner/na\nme",
        ] {
            assert_eq!(normalise_repo(bad), None, "{bad:?} should not normalise");
        }
        assert_eq!(normalise_repo(&format!("{}/b", "x".repeat(65))), None);
        assert_eq!(normalise_repo(&format!("a/{}", "x".repeat(129))), None);
    }

    #[test]
    fn service_name_normalisation_lowercases_and_validates() {
        assert_eq!(
            normalise_service_name("Builder").as_deref(),
            Some("builder")
        );
        assert_eq!(normalise_service_name("  ci-2 ").as_deref(), Some("ci-2"));
        assert_eq!(
            normalise_service_name("a_b.c-9").as_deref(),
            Some("a_b.c-9")
        );
        for bad in [
            "",
            " ",
            "a b",
            // A `/` would make the name look like a repo subject once rendered.
            "a/b",
            // A `:` would let a name spell another id form.
            "key:deadbeef",
            "a:b",
            // A leading `-` reads as a flag; a leading `.` invites `..`.
            "-x",
            "..",
            ".hidden",
            "naïve",
            "a\nb",
        ] {
            assert_eq!(normalise_service_name(bad), None, "{bad:?}");
        }
        assert_eq!(
            normalise_service_name(&"x".repeat(MAX_SERVICE_NAME_LEN)).as_deref(),
            Some("x".repeat(MAX_SERVICE_NAME_LEN).as_str())
        );
        assert_eq!(
            normalise_service_name(&"x".repeat(MAX_SERVICE_NAME_LEN + 1)),
            None
        );
    }

    #[test]
    fn an_agent_subject_key_round_trips_through_parse() {
        let ns = NsNodeId::from_parts(7, 7);
        let key = agent_subject_key(&ns, "builder");
        assert_eq!(key.to_string(), format!("{ns}/workload:agent:builder"));
        assert_eq!(SubjectKey::parse(&key.to_string()), Some(key.clone()));
        assert_eq!(key.kind(), SubjectKind::Workload);
        // Namespace-scoped: the same name in two namespaces is two subjects.
        assert_ne!(
            key,
            agent_subject_key(&NsNodeId::from_parts(8, 8), "builder")
        );
        // And never the reserved `gha` namespace.
        assert_ne!(key.ns(), Some(WORKLOAD_NS_GHA));
    }
}
