//! Team management for `POST /auth/teams` (framework-agnostic).
//!
//! A team belongs to one org (a root node of a user-named kind). Reading an
//! org's teams and their members needs a role on the org; every change needs
//! the ladder's highest role there (inherited and team roles count). Member
//! managers below the highest role ([`AuthContext::member_manager_role`]) can
//! grant teams roles through `/auth/members`, but never shape the teams
//! themselves. Every change is audited (`team.create`, `team.rename`,
//! `team.delete`, `team.member.add`, `team.member.remove`; refusals as
//! `<action>.denied`).

use forgs::api::{TeamInfo, TeamList, TeamMemberInfo, TeamMemberList};
use forgs::{NsNodeId, Role, SubjectKey, TeamId, UserId};
use forgs_store::{StoreError, Team};

use crate::audit::AuditEvent;
use crate::context::AuthContext;
use crate::error::{store_err, ApiError};
use crate::members::{addable_user, require_role, target_user};

fn info(t: &Team, member_count: u64) -> TeamInfo {
    TeamInfo {
        id: t.id.to_string(),
        org: t.org.to_string(),
        name: t.name.clone(),
        subject: t.subject().to_string(),
        member_count,
        created_at: t.created_at,
    }
}

/// The team of `org` named or identified by `team`, or `404`.
async fn find(ctx: &AuthContext, org: NsNodeId, team: &str) -> Result<Team, ApiError> {
    let team = team.trim();
    let found = if let Ok(id) = TeamId::parse(team) {
        ctx.store()
            .team(id)
            .await
            .map_err(store_err("team"))?
            .filter(|t| t.org == org)
    } else {
        ctx.store()
            .team_by_name(org, team)
            .await
            .map_err(store_err("team_by_name"))?
    };
    found.ok_or(ApiError::NotFound)
}

async fn member_count(ctx: &AuthContext, team: TeamId) -> Result<u64, ApiError> {
    Ok(ctx
        .store()
        .team_members(team)
        .await
        .map_err(store_err("team_members"))?
        .len() as u64)
}

fn admin(ctx: &AuthContext) -> Role {
    ctx.store().roles().highest()
}

fn team_err(what: &'static str) -> impl Fn(StoreError) -> ApiError {
    move |e| match e {
        StoreError::NotAnOrg => ApiError::BadRequest,
        StoreError::NameTaken => ApiError::CONFLICT,
        StoreError::Dangling => ApiError::NotFound,
        other => store_err(what)(other),
    }
}

async fn record(
    ctx: &AuthContext,
    action: &str,
    org: NsNodeId,
    user: UserId,
    target: &SubjectKey,
    detail: Option<String>,
) {
    let mut e = AuditEvent::new(ctx.now(), action)
        .ns(org)
        .subject(&SubjectKey::user(user))
        .target(target.to_string());
    if let Some(d) = detail {
        e = e.detail(d);
    }
    ctx.audit().record(e).await;
}

/// The org's teams, by name.
///
/// # Errors
///
/// `403` for a caller with no role on `org`, `500` on storage failure.
pub async fn list(ctx: &AuthContext, user: UserId, org: &str) -> Result<TeamList, ApiError> {
    let lowest = ctx.store().roles().lowest();
    let org = require_role(ctx, user, org, lowest, "team.list").await?;
    let teams = ctx
        .store()
        .teams_of_org(org)
        .await
        .map_err(store_err("teams_of_org"))?;
    Ok(TeamList {
        org: org.to_string(),
        teams: teams.iter().map(|(t, n)| info(t, *n)).collect(),
    })
}

/// A team's members, by username.
///
/// # Errors
///
/// `403` for a caller with no role on `org`, `404` for an unknown team.
pub async fn members(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    team: &str,
) -> Result<TeamMemberList, ApiError> {
    let lowest = ctx.store().roles().lowest();
    let org = require_role(ctx, user, org, lowest, "team.members").await?;
    let team = find(ctx, org, team).await?;
    let users = ctx
        .store()
        .team_members(team.id)
        .await
        .map_err(store_err("team_members"))?;
    Ok(TeamMemberList {
        team: info(&team, users.len() as u64),
        members: users
            .into_iter()
            .map(|u| TeamMemberInfo {
                user_id: u.id.to_string(),
                username: u.username,
                display_name: u.display_name,
            })
            .collect(),
    })
}

/// Create a team named `name` in `org`.
///
/// # Errors
///
/// `403` for a non-admin, `400` when `org` is not an org,
/// `400 username_invalid` for a bad name, `409 conflict` for a taken one.
pub async fn create(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    name: &str,
) -> Result<TeamInfo, ApiError> {
    let org = require_role(ctx, user, org, admin(ctx), "team.create").await?;
    let now = ctx.now();
    let id = ctx
        .store()
        .create_team(org, name, now)
        .await
        .map_err(team_err("create_team"))?;
    let team = ctx
        .store()
        .team(id)
        .await
        .map_err(store_err("team"))?
        .ok_or(ApiError::Internal)?;
    record(
        ctx,
        "team.create",
        org,
        user,
        &team.subject(),
        Some(format!("name={}", team.name)),
    )
    .await;
    Ok(info(&team, 0))
}

/// Rename a team.
///
/// # Errors
///
/// As [`create`], plus `404` for an unknown team.
pub async fn rename(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    team: &str,
    new_name: &str,
) -> Result<TeamInfo, ApiError> {
    let org = require_role(ctx, user, org, admin(ctx), "team.rename").await?;
    let old = find(ctx, org, team).await?;
    ctx.store()
        .rename_team(old.id, new_name)
        .await
        .map_err(team_err("rename_team"))?;
    let team = ctx
        .store()
        .team(old.id)
        .await
        .map_err(store_err("team"))?
        .ok_or(ApiError::NotFound)?;
    record(
        ctx,
        "team.rename",
        org,
        user,
        &team.subject(),
        Some(format!("from={} to={}", old.name, team.name)),
    )
    .await;
    let n = member_count(ctx, team.id).await?;
    Ok(info(&team, n))
}

/// Delete a team and every membership it holds.
///
/// # Errors
///
/// `403` for a non-admin, `404` for an unknown team.
pub async fn delete(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    team: &str,
) -> Result<(), ApiError> {
    let org = require_role(ctx, user, org, admin(ctx), "team.delete").await?;
    let team = find(ctx, org, team).await?;
    if !ctx
        .store()
        .delete_team(team.id)
        .await
        .map_err(store_err("delete_team"))?
    {
        return Err(ApiError::NotFound);
    }
    record(
        ctx,
        "team.delete",
        org,
        user,
        &team.subject(),
        Some(format!("name={}", team.name)),
    )
    .await;
    Ok(())
}

/// Add `username` to a team (idempotent).
///
/// # Errors
///
/// `403` for a non-admin, `404` for an unknown team or user (pending users
/// included).
pub async fn add_member(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    team: &str,
    username: &str,
) -> Result<(), ApiError> {
    let org = require_role(ctx, user, org, admin(ctx), "team.member.add").await?;
    let team = find(ctx, org, team).await?;
    let member = addable_user(ctx, username).await?;
    ctx.store()
        .add_team_member(team.id, member, ctx.now())
        .await
        .map_err(team_err("add_team_member"))?;
    record(
        ctx,
        "team.member.add",
        org,
        user,
        &team.subject(),
        Some(format!("user={}", SubjectKey::user(member))),
    )
    .await;
    Ok(())
}

/// Remove `username` from a team. Workload tokens minted from their API
/// keys that this leaves dead are deleted.
///
/// # Errors
///
/// `403` for a non-admin, `404` for an unknown team or user, or one not in
/// the team.
pub async fn remove_member(
    ctx: &AuthContext,
    user: UserId,
    org: &str,
    team: &str,
    username: &str,
) -> Result<(), ApiError> {
    let org = require_role(ctx, user, org, admin(ctx), "team.member.remove").await?;
    let team = find(ctx, org, team).await?;
    let member = target_user(ctx, username).await?;
    if !ctx
        .store()
        .remove_team_member(team.id, member)
        .await
        .map_err(store_err("remove_team_member"))?
    {
        return Err(ApiError::NotFound);
    }
    record(
        ctx,
        "team.member.remove",
        org,
        user,
        &team.subject(),
        Some(format!("user={}", SubjectKey::user(member))),
    )
    .await;
    Ok(())
}
