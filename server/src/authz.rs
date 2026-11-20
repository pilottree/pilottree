//! The server's side of authorization: loading the snapshot decisions are
//! made against, who is asking, and the [`Permit`] without which nothing is
//! written. The rules themselves are in `pilottree_core::authz`; nothing
//! here decides a permission.

use std::sync::Arc;

use axum::http::StatusCode;
use pilottree_core::authz::{
    AccountId, Actor, AiPolicy, CapabilityClass, CapabilityDef, CommandRule, Effect, Grant,
    GrantId, NodeEntry, NodeId, Pattern, Refusal, Request, RoleId, RuleId, Snapshot, SnapshotData,
    Subject,
};
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

/// How a request reached the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Web,
    Api,
    Cli,
    System,
    /// Reported by an agent over its own channel.
    Agent,
    /// A session's AI, through one of PilotTree's tools.
    Mcp,
}

impl Via {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Web => "web",
            Via::Api => "api",
            Via::Cli => "cli",
            Via::System => "system",
            Via::Agent => "agent",
            Via::Mcp => "mcp",
        }
    }
}

/// Who did something and from where: what an event records.
#[derive(Clone, Debug)]
pub struct Origin {
    /// `None` for the system itself and for someone not signed in yet.
    pub actor: Option<Uuid>,
    /// The agent that reported it, when it was not a person.
    pub agent: Option<Uuid>,
    /// The session whose AI did it; `actor` is then the session's owner.
    pub ai_session: Option<Uuid>,
    pub via: Via,
    pub request_id: Option<Uuid>,
    pub ip: Option<String>,
}

/// Proof that an operation was authorised. It cannot be built outside this
/// module, and every function that writes takes one — so a write that
/// skipped the permission check does not compile.
#[derive(Debug)]
pub struct Permit {
    origin: Origin,
}

impl Permit {
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// For what the system does itself: start-up and the command line.
    #[must_use]
    pub fn system(via: Via) -> Self {
        Self {
            origin: Origin {
                actor: None,
                agent: None,
                ai_session: None,
                via,
                request_id: None,
                ip: None,
            },
        }
    }

    /// For what the AI of a person's session does through PilotTree's
    /// tools. It permits recording what was asked and what became of it;
    /// whether it may be done is asked of the core each time.
    #[must_use]
    pub fn ai(owner: Uuid, session: Uuid) -> Self {
        Self {
            origin: Origin {
                actor: Some(owner),
                agent: None,
                ai_session: Some(session),
                via: Via::Mcp,
                request_id: None,
                ip: None,
            },
        }
    }

    /// For what a task that runs by itself does as the service identity
    /// it runs as. Whether that identity may is asked of the core first.
    #[must_use]
    pub fn service(account: Uuid) -> Self {
        Self {
            origin: Origin {
                actor: Some(account),
                agent: None,
                ai_session: None,
                via: Via::System,
                request_id: None,
                ip: None,
            },
        }
    }

    /// For what an agent reports about its own machine, once the channel
    /// has proved which agent it is. It permits recording that, on the
    /// agent's node — nothing an agent says changes anything else.
    #[must_use]
    pub fn agent(agent: Uuid, ip: Option<String>) -> Self {
        Self {
            origin: Origin {
                actor: None,
                agent: Some(agent),
                ai_session: None,
                via: Via::Agent,
                request_id: None,
                ip,
            },
        }
    }

    /// For the steps of signing in, which by nature come before anyone is
    /// signed in. `actor` is the account once the password has identified it.
    #[must_use]
    pub fn signing_in(actor: Option<Uuid>, request_id: Uuid, ip: Option<String>) -> Self {
        Self {
            origin: Origin {
                actor,
                agent: None,
                ai_session: None,
                via: Via::Web,
                request_id: Some(request_id),
                ip,
            },
        }
    }
}

/// How far a sign-in has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The password was right; the second factor is awaited.
    SecondFactor,
    /// A new account that has yet to set up its second factor.
    Enroll,
    Full,
}

impl Stage {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::SecondFactor => "second_factor",
            Stage::Enroll => "enroll",
            Stage::Full => "full",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "second_factor" => Some(Stage::SecondFactor),
            "enroll" => Some(Stage::Enroll),
            "full" => Some(Stage::Full),
            _ => None,
        }
    }
}

/// What an API token is limited to. It narrows its account's permissions
/// and never adds to them.
#[derive(Clone, Debug)]
pub struct TokenScope {
    pub token: Uuid,
    /// `None`: any capability.
    pub capabilities: Option<Vec<String>>,
    /// `None`: the whole tree; otherwise this node and below.
    pub node: Option<Uuid>,
}

/// The person behind a request.
#[derive(Clone, Debug)]
pub struct Principal {
    pub account: Uuid,
    pub username: String,
    pub stage: Stage,
    pub session: Option<Uuid>,
    pub token: Option<TokenScope>,
    pub reauth_at: Option<OffsetDateTime>,
    pub platform_admin: bool,
    pub origin: Origin,
}

impl Principal {
    #[must_use]
    pub fn actor(&self) -> Actor {
        Actor::Human(AccountId(self.account))
    }

    fn permit(&self) -> Permit {
        Permit {
            origin: self.origin.clone(),
        }
    }

    /// For changes to one's own account and sign-in.
    #[must_use]
    pub fn permit_self(&self) -> Permit {
        self.permit()
    }

    /// For asking that something be done, and having the request and what
    /// became of it recorded. Whether it is done is the core's to say.
    #[must_use]
    pub fn permit_asking(&self) -> Permit {
        self.permit()
    }

    /// For the platform's administration. Never through an API token: a
    /// token's scope is about the tree.
    pub fn permit_platform(&self) -> ApiResult<Permit> {
        if self.platform_admin && self.token.is_none() {
            Ok(self.permit())
        } else {
            Err(ApiError::forbidden(
                "not_platform_admin",
                "only a platform administrator may do this",
            ))
        }
    }

    /// What the grants say, narrowed by the token's scope if there is one.
    pub fn effect(
        &self,
        snapshot: &Snapshot,
        node: Uuid,
        capability: &str,
        now: OffsetDateTime,
    ) -> ApiResult<Effect> {
        let request = Request {
            actor: self.actor(),
            node: NodeId(node),
            capability,
            now,
        };
        let effect = snapshot.evaluate(&request)?.effect;
        Ok(if self.token_covers(snapshot, node, capability) {
            effect
        } else {
            Effect::Deny
        })
    }

    #[must_use]
    pub fn allowed(
        &self,
        snapshot: &Snapshot,
        node: Uuid,
        capability: &str,
        now: OffsetDateTime,
    ) -> bool {
        matches!(
            self.effect(snapshot, node, capability, now),
            Ok(Effect::Allow)
        )
    }

    /// For an operation on a node that needs a capability there.
    pub fn permit_node(
        &self,
        snapshot: &Snapshot,
        node: Uuid,
        capability: &str,
        now: OffsetDateTime,
    ) -> ApiResult<Permit> {
        match self.effect(snapshot, node, capability, now)? {
            Effect::Allow => Ok(self.permit()),
            // The approval queue arrives with M3; until then this is a refusal that says why.
            Effect::Approval => Err(ApiError::forbidden(
                "approval_required",
                format!("{capability} on this node needs an approval, which is not available yet"),
            )),
            Effect::Deny => Err(ApiError::forbidden(
                "forbidden",
                format!("{capability} is not allowed on this node"),
            )),
        }
    }

    /// For a change the core's own rules have been asked about
    /// (`check_grant_change` and its siblings).
    pub fn permit_checked(&self, checked: Result<(), Refusal>) -> ApiResult<Permit> {
        checked?;
        if self.token.is_some() {
            return Err(ApiError::forbidden(
                "not_with_a_token",
                "this cannot be done with an API token",
            ));
        }
        Ok(self.permit())
    }

    /// For something the core's own rules were asked about and that only
    /// narrows — setting an emergency stop — so that a script may do it
    /// with a token whose scope covers the node.
    pub fn permit_narrowing(
        &self,
        snapshot: &Snapshot,
        node: Uuid,
        checked: Result<(), Refusal>,
    ) -> ApiResult<Permit> {
        checked?;
        if !self.token_covers(snapshot, node, pilottree_core::authz::VIEW) {
            return Err(ApiError::forbidden(
                "forbidden",
                "this token does not cover that node",
            ));
        }
        Ok(self.permit())
    }

    /// Whether a token, if the request came with one, reaches this
    /// capability on this node.
    #[must_use]
    pub fn token_covers(&self, snapshot: &Snapshot, node: Uuid, capability: &str) -> bool {
        let Some(scope) = &self.token else {
            return true;
        };
        let capability_ok = scope
            .capabilities
            .as_ref()
            .is_none_or(|list| list.iter().any(|key| key == capability));
        let node_ok = scope
            .node
            .is_none_or(|root| snapshot.is_at_or_below(NodeId(node), NodeId(root)));
        capability_ok && node_ok
    }
}

// ───────────────────────── text ↔ core types ─────────────────────────

pub fn effect_text(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Approval => "approval",
        Effect::Deny => "deny",
    }
}

pub fn parse_effect(text: &str) -> Option<Effect> {
    match text {
        "allow" => Some(Effect::Allow),
        "approval" => Some(Effect::Approval),
        "deny" => Some(Effect::Deny),
        _ => None,
    }
}

pub fn policy_text(policy: AiPolicy) -> &'static str {
    match policy {
        AiPolicy::Off => "off",
        AiPolicy::Read => "read",
        AiPolicy::Approval => "approval",
        AiPolicy::Full => "full",
    }
}

pub fn parse_policy(text: &str) -> Option<AiPolicy> {
    match text {
        "off" => Some(AiPolicy::Off),
        "read" => Some(AiPolicy::Read),
        "approval" => Some(AiPolicy::Approval),
        "full" => Some(AiPolicy::Full),
        _ => None,
    }
}

pub fn class_text(class: CapabilityClass) -> &'static str {
    match class {
        CapabilityClass::Read => "read",
        CapabilityClass::Change => "change",
    }
}

pub fn subject_parts(subject: Subject) -> (&'static str, Uuid) {
    match subject {
        Subject::Account(AccountId(id)) => ("account", id),
        Subject::Role(RoleId(id)) => ("role", id),
        Subject::AiOf(AccountId(id)) => ("ai_of", id),
    }
}

pub fn parse_subject(kind: &str, id: Uuid) -> Option<Subject> {
    match kind {
        "account" => Some(Subject::Account(AccountId(id))),
        "role" => Some(Subject::Role(RoleId(id))),
        "ai_of" => Some(Subject::AiOf(AccountId(id))),
        _ => None,
    }
}

// ───────────────────────── the snapshot ─────────────────────────

/// Changes to what decisions are computed from take this lock first, so that
/// each is checked against the state the one before it left.
const AUTHZ_LOCK: i64 = 0x7074_617a; // "ptaz"

pub async fn lock(conn: &mut PgConnection) -> ApiResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHZ_LOCK)
        .execute(conn)
        .await?;
    Ok(())
}

fn not_initialized() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "not_initialized",
        "PilotTree has not been set up yet",
    )
}

/// Reads everything a decision depends on. Inside a transaction that holds
/// [`lock`], this is the state the next change will be checked against.
pub async fn load(conn: &mut PgConnection) -> ApiResult<Snapshot> {
    let corrupt = |what: &str, value: &str| {
        ApiError::internal(format!("unexpected {what} in the database: {value}"))
    };

    let mut data = SnapshotData::default();
    for row in sqlx::query("SELECT id, parent_id, ai_policy FROM node")
        .fetch_all(&mut *conn)
        .await?
    {
        let policy: Option<String> = row.get("ai_policy");
        let ai_policy = match policy {
            Some(text) => Some(parse_policy(&text).ok_or_else(|| corrupt("AI policy", &text))?),
            None => None,
        };
        data.nodes.push(NodeEntry {
            id: NodeId(row.get("id")),
            parent: row.get::<Option<Uuid>, _>("parent_id").map(NodeId),
            ai_policy,
        });
    }
    if data.nodes.is_empty() {
        return Err(not_initialized());
    }
    for row in sqlx::query("SELECT key, class, ai_usable FROM capability")
        .fetch_all(&mut *conn)
        .await?
    {
        let class: String = row.get("class");
        data.capabilities.push(CapabilityDef {
            key: row.get::<String, _>("key").as_str().into(),
            class: if class == "read" {
                CapabilityClass::Read
            } else {
                CapabilityClass::Change
            },
            ai_usable: row.get("ai_usable"),
        });
    }
    data.accounts = sqlx::query_scalar::<_, Uuid>("SELECT id FROM account WHERE status = 'active'")
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(AccountId)
        .collect();
    let members = sqlx::query(
        "SELECT m.role_id, m.account_id FROM role_member m JOIN role r ON r.id = m.role_id WHERE r.scope = 'project'",
    )
    .fetch_all(&mut *conn)
    .await?;
    data.role_members = members
        .iter()
        .map(|row| (RoleId(row.get("role_id")), AccountId(row.get("account_id"))))
        .collect();
    let grants = sqlx::query(
        "SELECT id, subject_type, subject_id, node_id, capability, effect, expires_at
         FROM node_grant WHERE revoked_at IS NULL",
    )
    .fetch_all(&mut *conn)
    .await?;
    for row in grants {
        let kind: String = row.get("subject_type");
        let effect: String = row.get("effect");
        data.grants.push(Grant {
            id: GrantId(row.get("id")),
            subject: parse_subject(&kind, row.get("subject_id"))
                .ok_or_else(|| corrupt("subject", &kind))?,
            node: NodeId(row.get("node_id")),
            capability: row.get::<String, _>("capability").as_str().into(),
            effect: parse_effect(&effect).ok_or_else(|| corrupt("effect", &effect))?,
            expires_at: row.get("expires_at"),
        });
    }
    for row in sqlx::query("SELECT id, node_id, pattern, effect FROM command_rule")
        .fetch_all(&mut *conn)
        .await?
    {
        let (pattern, effect): (String, String) = (row.get("pattern"), row.get("effect"));
        data.rules.push(CommandRule {
            id: RuleId(row.get("id")),
            node: NodeId(row.get("node_id")),
            pattern: Pattern::parse(&pattern).map_err(|_| corrupt("pattern", &pattern))?,
            effect: parse_effect(&effect).ok_or_else(|| corrupt("effect", &effect))?,
        });
    }
    data.halts =
        sqlx::query_scalar::<_, Uuid>("SELECT node_id FROM ai_halt WHERE lifted_at IS NULL")
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(NodeId)
            .collect();
    Ok(Snapshot::build(data)?)
}

/// Refuses to commit a change that left the project without an owner when
/// it had one. The core's checks already refuse such a change one by one;
/// this is the net under them, run on the state actually written.
pub async fn ensure_owner_remains(
    conn: &mut PgConnection,
    before: &Snapshot,
    now: OffsetDateTime,
) -> ApiResult<()> {
    if before.root_manager_gap(now).is_some() {
        return Ok(());
    }
    match load(conn).await?.root_manager_gap(now) {
        None => Ok(()),
        Some(at) => Err(Refusal::NoRootManagerLeft { at }.into()),
    }
}

/// The snapshot read paths decide against, reloaded when the database says
/// something it depends on has changed.
#[derive(Default)]
pub struct SnapshotCache {
    cached: RwLock<Option<(i64, Arc<Snapshot>)>>,
}

impl SnapshotCache {
    pub async fn current(&self, pool: &PgPool) -> ApiResult<Arc<Snapshot>> {
        let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM authz_epoch")
            .fetch_one(pool)
            .await?;
        if let Some((cached_epoch, snapshot)) = &*self.cached.read().await
            && *cached_epoch == epoch
        {
            return Ok(Arc::clone(snapshot));
        }
        // One consistent view of the epoch and of the rows it stands for.
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM authz_epoch")
            .fetch_one(&mut *tx)
            .await?;
        let snapshot = Arc::new(load(&mut tx).await?);
        tx.commit().await?;
        *self.cached.write().await = Some((epoch, Arc::clone(&snapshot)));
        Ok(snapshot)
    }
}
