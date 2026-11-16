//! What every request handler shares.

use std::sync::Arc;

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::authz::SnapshotCache;
use crate::config::Config;
use crate::crypto::{MasterKey, Passwords};
use crate::error::ApiResult;

/// Where the time comes from; a test supplies its own.
pub type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

pub struct Inner {
    pub pool: PgPool,
    pub config: Config,
    pub master_key: MasterKey,
    pub passwords: Passwords,
    pub snapshots: SnapshotCache,
    pub clock: Clock,
    pub started_at: OffsetDateTime,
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
        passwords: Passwords,
        clock: Clock,
    ) -> Self {
        let started_at = clock();
        Self(Arc::new(Inner {
            pool,
            config,
            master_key,
            passwords,
            snapshots: SnapshotCache::default(),
            clock,
            started_at,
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
