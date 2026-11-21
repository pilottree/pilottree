//! A delivery, on the machine: merging a session's branch onto the branch
//! it is to go to, in a clean copy, running the checks there, and sending
//! the merge to where the code comes from when a person has approved.
//!
//! It is done as the session's Linux user — the merge is the owner's, made
//! with the owner's own access to the repository — and with nothing of the
//! session itself: no secret, no development database.

use std::collections::BTreeMap;
use std::sync::Arc;

use pilottree_proto::message::{Up, delivery_key, push_key};
use pilottree_proto::session::{SessionSpec, valid_cache_name};
use pilottree_proto::turn::{Deliver, Delivered, one_line};
use uuid::Uuid;

use super::{Inner, locked, workspace};
use crate::exec::{self, Cmd, UserInfo};

impl Inner {
    /// What every working directory of a session's node is given that is
    /// not the session's own: the setup's variables and its caches.
    pub(super) async fn plain_env(
        &self,
        user: &UserInfo,
        spec: &SessionSpec,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (name, value) in &spec.setup.env {
            if exec::valid_env_name(name) {
                env.insert(name.clone(), value.clone());
            }
        }
        for (name, dir_name) in &spec.setup.cache {
            if exec::valid_env_name(name) && valid_cache_name(dir_name) {
                let cache = workspace::cache_of(&user.home, spec, dir_name);
                let cache = cache.to_string_lossy().into_owned();
                let made = self
                    .runner
                    .run(user, Cmd::new(["mkdir", "-p", &cache]))
                    .await;
                if made.is_ok_and(|out| out.ok()) {
                    env.insert(name.clone(), cache);
                }
            }
        }
        env
    }

    pub(super) async fn deliver(self: &Arc<Self>, asked: Deliver) {
        let report = match self.delivered(&asked).await {
            Ok(report) => report,
            Err(error) => Delivered {
                delivery: asked.delivery,
                run: asked.run,
                error,
                ..Delivered::default()
            },
        };
        tracing::info!(
            delivery = %asked.delivery,
            merged = !report.merged.is_empty(),
            error = %report.error,
            "a delivery was looked at"
        );
        let message = Up::Delivered {
            delivered: Box::new(report),
        };
        self.turns
            .outbox
            .put(&delivery_key(asked.delivery, asked.run), &message);
        self.send(message).await;
    }

    async fn delivered(&self, asked: &Deliver) -> Result<Delivered, String> {
        let entry = locked(&self.book)
            .sessions
            .get(&asked.session)
            .cloned()
            .ok_or("this machine does not know the session")?;
        let spec = &entry.spec;
        let repository = spec
            .repository
            .as_ref()
            .ok_or("the session has no repository: there is nothing to merge into")?;
        let user = self.runner.ensure_user(&spec.user).await?;
        // One at a time on a person's copy of a repository.
        let turn = {
            let key = (spec.user.clone(), repository.node);
            Arc::clone(locked(&self.repositories).entry(key).or_default())
        };
        let _held = turn.lock().await;
        let env = self.plain_env(&user, spec).await;
        let masks = super::known_masks(&self.live, asked.session)
            .await
            .ok_or("what this session must not show is not known yet")?;
        let title = one_line(&asked.title);
        let mut message = format!(
            "Deliver: {}\n\nPilotTree-Session: {}\nPilotTree-Delivery: {}\nPilotTree-User: {}\n",
            if title.is_empty() { &spec.name } else { &title },
            asked.session,
            asked.delivery,
            spec.user,
        );
        let approver = one_line(&asked.approved_by);
        if asked.merge && !approver.is_empty() {
            message.push_str(&format!("Approved-by: {approver}\n"));
        }
        let with_env = workspace::CheckEnv {
            env: env.into_iter().collect(),
            masks,
        };
        Ok(workspace::deliver(&self.runner, &user, spec, asked, &with_env, &message).await)
    }

    /// Sends a session's branch to where the code comes from, so that
    /// someone else can carry the work on from it.
    pub(super) async fn push_branch(self: &Arc<Self>, request: Uuid, session: Uuid) {
        let pushed = async {
            let entry = locked(&self.book)
                .sessions
                .get(&session)
                .cloned()
                .ok_or("this machine does not know the session")?;
            let repository = entry
                .spec
                .repository
                .as_ref()
                .ok_or("the session has no repository: there is no branch to hand over")?;
            let user = self.runner.ensure_user(&entry.spec.user).await?;
            let turn = {
                let key = (entry.spec.user.clone(), repository.node);
                Arc::clone(locked(&self.repositories).entry(key).or_default())
            };
            let _held = turn.lock().await;
            workspace::push_branch(&self.runner, &user, &entry.spec).await
        }
        .await;
        let (head, dirty, error) = match pushed {
            Ok((head, dirty)) => (head, dirty, String::new()),
            Err(error) => (String::new(), false, error),
        };
        let message = Up::BranchPushed {
            request,
            session,
            head,
            dirty,
            error,
        };
        self.turns.outbox.put(&push_key(request), &message);
        self.send(message).await;
    }
}
