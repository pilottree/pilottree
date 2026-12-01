//! What every request handler shares.

use std::sync::Arc;

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::agents::{Hub, Programs};
use crate::authz::SnapshotCache;
use crate::config::Config;
use crate::crypto::{MasterKey, Passwords};
use crate::error::ApiResult;
use crate::keys::ServerKeys;

/// Where the time comes from; a test supplies its own.
pub type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

pub struct Inner {
    pub pool: PgPool,
    pub config: Config,
    pub master_key: MasterKey,
    pub passwords: Passwords,
    /// The key agents know the server by, and the one it signs with.
    pub keys: ServerKeys,
    /// The agents connected to this process.
    pub agents: Hub,
    /// The agent programs this server can hand out.
    pub programs: Programs,
    /// Held while a backup is being made: one at a time.
    pub backup_lock: tokio::sync::Mutex<()>,
    /// The bucket backups are copied to, where one is configured.
    pub backup_s3: Option<crate::s3::S3>,
    /// For passkeys. `None` where a browser would refuse them anyway: the
    /// console must be reached over HTTPS (or on `localhost`), at a host name.
    pub webauthn: Option<webauthn_rs::Webauthn>,
    pub snapshots: SnapshotCache,
    pub clock: Clock,
    pub started_at: OffsetDateTime,
    /// Says which operation has changed, to whoever waits on one.
    pub op_changed: tokio::sync::broadcast::Sender<uuid::Uuid>,
    /// The deployments this process is carrying through, and the tool
    /// calls it has yet to answer.
    pub deploys: std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>,
    /// The batches this process is carrying on.
    pub batches: std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>,
    pub calls: crate::tools::Calls,
    /// The epoch of the snapshot machines were last told their sessions'
    /// policies from.
    pub policies_told: std::sync::atomic::AtomicI64,
    /// What sessions' runtimes show for signing in, as machines last said.
    pub sign_ins: crate::sessions::SignIns,
    /// The previews browsers have open, as last checked.
    pub previews: crate::preview::Previews,
    /// What is kept about people's own browsers between requests.
    pub browsers: crate::browser::Browsers,
    /// When what is no longer kept was last looked for.
    pub retention: crate::retention::Looked,
    /// How a name is looked up, and when the sites' names last were.
    pub resolver: std::sync::RwLock<Resolver>,
    pub resolved_at: std::sync::Mutex<Option<time::OffsetDateTime>>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(
        pool: PgPool,
        config: Config,
        master_key: MasterKey,
        keys: ServerKeys,
        passwords: Passwords,
        clock: Clock,
    ) -> Self {
        let started_at = clock();
        let webauthn = relying_party(&config.public_origin);
        let programs = Programs::load(config.agent_dir.as_deref(), &keys.signing);
        let backup_s3 = config.backup_s3.clone().and_then(|bucket| {
            crate::s3::S3::new(bucket)
                .inspect_err(
                    |error| tracing::error!(%error, "backups cannot be copied to the bucket"),
                )
                .ok()
        });
        Self(Arc::new(Inner {
            pool,
            config,
            master_key,
            passwords,
            keys,
            agents: Hub::default(),
            backup_lock: tokio::sync::Mutex::new(()),
            backup_s3,
            programs,
            webauthn,
            snapshots: SnapshotCache::default(),
            clock,
            started_at,
            op_changed: tokio::sync::broadcast::channel(1024).0,
            deploys: std::sync::Mutex::default(),
            batches: std::sync::Mutex::default(),
            calls: crate::tools::Calls::default(),
            policies_told: std::sync::atomic::AtomicI64::new(0),
            sign_ins: crate::sessions::SignIns::default(),
            previews: crate::preview::Previews::default(),
            browsers: crate::browser::Browsers::default(),
            retention: crate::retention::Looked::default(),
            resolver: std::sync::RwLock::new(Arc::new(system_resolver)),
            resolved_at: std::sync::Mutex::new(None),
        }))
    }

    /// Now, to the microsecond — the precision the database keeps, so a
    /// time written and read back is the same time.
    #[must_use]
    pub fn now(&self) -> OffsetDateTime {
        let now = (self.clock)();
        now.replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
            .expect("a valid nanosecond")
    }

    /// The same server, holding other agent programs. For tests of updating.
    #[must_use]
    pub fn with_programs(self, programs: Programs) -> Self {
        let inner =
            Arc::try_unwrap(self.0).unwrap_or_else(|_| panic!("the state is shared already"));
        Self(Arc::new(Inner { programs, ..inner }))
    }

    /// The snapshot to decide read requests against.
    pub async fn snapshot(&self) -> ApiResult<Arc<pilottree_core::authz::Snapshot>> {
        self.snapshots.current(&self.pool).await
    }
}

/// The system clock.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(OffsetDateTime::now_utc)
}

/// The WebAuthn relying party for the console's origin, if it can be one.
fn relying_party(origin: &str) -> Option<webauthn_rs::Webauthn> {
    let url = webauthn_rs::prelude::Url::parse(origin).ok()?;
    let host = url.host_str()?;
    // A browser offers passkeys in a secure context only, and never for an address.
    let secure = url.scheme() == "https" || host == "localhost";
    let named = host.parse::<std::net::IpAddr>().is_err() && !host.starts_with('[');
    if !(secure && named) {
        return None;
    }
    webauthn_rs::WebauthnBuilder::new(host, &url)
        .ok()?
        .rp_name(pilottree_core::PRODUCT_NAME)
        .build()
        .ok()
}

/// Looks a name up: its addresses, or `None` when it could not be asked.
pub type Resolver = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>>
        + Send
        + Sync,
>;

/// The machine's own way of looking a name up.
fn system_resolver(
    name: String,
) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>> {
    Box::pin(async move {
        let looked = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host((name.as_str(), 0)),
        )
        .await;
        match looked {
            Ok(Ok(found)) => Some(found.map(|address| address.ip().to_string()).collect()),
            // No such name is an answer; not being able to ask is not.
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
            _ => None,
        }
    })
}

impl AppState {
    /// What a name resolves to now.
    pub async fn resolve(&self, name: &str) -> Option<Vec<String>> {
        let resolver = Arc::clone(
            &self
                .resolver
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        resolver(name.to_owned()).await
    }
}

#[cfg(test)]
mod tests {
    use super::relying_party;

    #[test]
    fn passkeys_need_a_secure_origin_with_a_name() {
        assert!(relying_party("https://tree.example.com").is_some());
        assert!(relying_party("https://tree.example.com:8443").is_some());
        assert!(relying_party("http://localhost:8080").is_some());
        for origin in [
            "http://tree.example.com",
            "https://192.0.2.10",
            "http://192.0.2.10:8080",
            "https://[2001:db8::1]",
        ] {
            assert!(relying_party(origin).is_none(), "{origin}");
        }
    }
}
