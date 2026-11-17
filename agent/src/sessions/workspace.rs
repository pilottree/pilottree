//! A session's working directory: a worktree of the person's own copy of
//! the repository, on a branch of its own — or, without a repository, an
//! empty directory.
//!
//! Everything here runs as the session's Linux user, in its home:
//!
//! ```text
//! ~/pilottree/repos/<repository node>.git   the person's copy, shared by their sessions
//! ~/pilottree/sessions/<session>            the session's worktree
//! ~/pilottree/cache/<repository node>/…     what the sessions on a repository share
//! ```

use std::path::{Path, PathBuf};

use pilottree_proto::session::{SessionSpec, valid_ref, valid_url};
use uuid::Uuid;

use crate::exec::{Cmd, UserInfo};
use crate::helper::Runner;

/// How long fetching a repository may take.
const FETCH_SECONDS: u64 = 900;

#[must_use]
pub fn dir_of(home: &Path, id: Uuid) -> PathBuf {
    home.join("pilottree/sessions")
        .join(id.simple().to_string())
}

fn repo_of(home: &Path, node: Uuid) -> PathBuf {
    home.join("pilottree/repos")
        .join(format!("{}.git", node.simple()))
}

/// Where the sessions of one repository keep what they share.
#[must_use]
pub fn cache_of(home: &Path, spec: &SessionSpec, name: &str) -> PathBuf {
    let scope = spec
        .repository
        .as_ref()
        .map_or_else(|| "none".to_owned(), |repo| repo.node.simple().to_string());
    home.join("pilottree/cache").join(scope).join(name)
}

async fn run(runner: &Runner, user: &UserInfo, cmd: Cmd) -> Result<String, String> {
    let program = cmd.argv.first().cloned().unwrap_or_default();
    let out = runner.run(user, cmd).await?;
    if out.ok() {
        Ok(out.stdout)
    } else {
        Err(format!("{program}: {}", out.reason()))
    }
}

async fn exists(runner: &Runner, user: &UserInfo, path: &Path) -> bool {
    let path = path.to_string_lossy();
    runner
        .run(user, Cmd::new(["test", "-e", &path]))
        .await
        .is_ok_and(|out| out.ok())
}

fn git(repo: &Path) -> Vec<String> {
    vec![
        "git".to_owned(),
        "-C".to_owned(),
        repo.to_string_lossy().into_owned(),
    ]
}

fn with(mut argv: Vec<String>, more: &[&str]) -> Cmd {
    argv.extend(more.iter().map(|arg| (*arg).to_owned()));
    // Never wait for a password nobody is there to type.
    Cmd::new(argv).env("GIT_TERMINAL_PROMPT", "0")
}

/// The ref a new session starts from.
async fn base_ref(
    runner: &Runner,
    user: &UserInfo,
    repo: &Path,
    base: &str,
) -> Result<String, String> {
    if !base.is_empty() {
        return Ok(format!("refs/remotes/origin/{base}"));
    }
    // What the remote itself calls its main branch.
    let _ = run(
        runner,
        user,
        with(git(repo), &["remote", "set-head", "origin", "--auto"]),
    )
    .await;
    let head = run(
        runner,
        user,
        with(git(repo), &["symbolic-ref", "refs/remotes/origin/HEAD"]),
    )
    .await
    .map_err(|_| {
        "the repository has no default branch: name the branch to start from".to_owned()
    })?;
    Ok(head.trim().to_owned())
}

/// Makes the session's working directory if it is not there, and returns it.
pub async fn prepare(
    runner: &Runner,
    user: &UserInfo,
    spec: &SessionSpec,
) -> Result<PathBuf, String> {
    let dir = dir_of(&user.home, spec.id);
    if exists(runner, user, &dir).await {
        return Ok(dir);
    }
    let dir_text = dir.to_string_lossy().into_owned();
    let Some(repository) = &spec.repository else {
        run(runner, user, Cmd::new(["mkdir", "-p", &dir_text])).await?;
        return Ok(dir);
    };
    if !valid_url(&repository.url) {
        return Err("the repository's address is not one that can be fetched".to_owned());
    }
    if !valid_ref(&spec.branch) || !(repository.base.is_empty() || valid_ref(&repository.base)) {
        return Err("that is not a branch's name".to_owned());
    }
    let repo = repo_of(&user.home, repository.node);
    let repo_text = repo.to_string_lossy().into_owned();
    if !exists(runner, user, &repo).await {
        let parent = repo
            .parent()
            .expect("under the home")
            .to_string_lossy()
            .into_owned();
        run(runner, user, Cmd::new(["mkdir", "-p", &parent])).await?;
        run(
            runner,
            user,
            Cmd::new(["git", "init", "--quiet", "--bare", &repo_text]),
        )
        .await?;
        run(
            runner,
            user,
            with(git(&repo), &["remote", "add", "origin", &repository.url]),
        )
        .await?;
    } else {
        // The address may have been corrected since.
        run(
            runner,
            user,
            with(
                git(&repo),
                &["remote", "set-url", "origin", &repository.url],
            ),
        )
        .await?;
    }
    run(
        runner,
        user,
        with(
            git(&repo),
            &[
                "fetch",
                "--quiet",
                "--prune",
                "origin",
                "+refs/heads/*:refs/remotes/origin/*",
            ],
        )
        .timeout(FETCH_SECONDS),
    )
    .await
    .map_err(|error| format!("the repository could not be fetched ({error})"))?;

    let sessions = dir
        .parent()
        .expect("under the home")
        .to_string_lossy()
        .into_owned();
    run(runner, user, Cmd::new(["mkdir", "-p", &sessions])).await?;
    let branch_ref = format!("refs/heads/{}", spec.branch);
    let has_branch = runner
        .run(
            user,
            with(
                git(&repo),
                &["show-ref", "--verify", "--quiet", &branch_ref],
            ),
        )
        .await
        .is_ok_and(|out| out.ok());
    if has_branch {
        // The branch outlived an earlier working directory: take it up again.
        run(
            runner,
            user,
            with(
                git(&repo),
                &["worktree", "add", "--quiet", &dir_text, &spec.branch],
            )
            .timeout(300),
        )
        .await?;
    } else {
        let base = base_ref(runner, user, &repo, &repository.base).await?;
        run(
            runner,
            user,
            with(
                git(&repo),
                &[
                    "worktree",
                    "add",
                    "--quiet",
                    "-b",
                    &spec.branch,
                    &dir_text,
                    &base,
                ],
            )
            .timeout(300),
        )
        .await
        .map_err(|error| format!("the working directory could not be made ({error})"))?;
    }
    Ok(dir)
}

/// What the working directory holds that would be lost with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    pub disk_bytes: Option<u64>,
    pub ahead: Option<u32>,
    pub dirty: Option<bool>,
}

pub async fn inspect(runner: &Runner, user: &UserInfo, spec: &SessionSpec) -> Inspection {
    let dir = dir_of(&user.home, spec.id);
    let dir_text = dir.to_string_lossy().into_owned();
    let mut found = Inspection::default();
    if let Ok(out) = run(
        runner,
        user,
        Cmd::new(["du", "-sk", &dir_text]).timeout(120),
    )
    .await
    {
        found.disk_bytes = out
            .split_whitespace()
            .next()
            .and_then(|kilobytes| kilobytes.parse::<u64>().ok())
            .map(|kilobytes| kilobytes * 1024);
    }
    let Some(repository) = &spec.repository else {
        return found;
    };
    if let Ok(out) = run(runner, user, with(git(&dir), &["status", "--porcelain"])).await {
        found.dirty = Some(!out.trim().is_empty());
    }
    let repo = repo_of(&user.home, repository.node);
    if let Ok(base) = base_ref(runner, user, &repo, &repository.base).await {
        let range = format!("{base}..HEAD");
        if let Ok(out) = run(
            runner,
            user,
            with(git(&dir), &["rev-list", "--count", &range]),
        )
        .await
        {
            found.ahead = out.trim().parse().ok();
        }
    }
    found
}

/// Removes the working directory. The branch stays in the person's copy
/// of the repository, with every commit made on it.
pub async fn remove(runner: &Runner, user: &UserInfo, spec: &SessionSpec) -> Result<(), String> {
    let dir = dir_of(&user.home, spec.id);
    let dir_text = dir.to_string_lossy().into_owned();
    if let Some(repository) = &spec.repository {
        let repo = repo_of(&user.home, repository.node);
        if exists(runner, user, &repo).await {
            let _ = run(
                runner,
                user,
                with(git(&repo), &["worktree", "remove", "--force", &dir_text]).timeout(300),
            )
            .await;
            let _ = run(runner, user, with(git(&repo), &["worktree", "prune"])).await;
        }
    }
    run(
        runner,
        user,
        Cmd::new(["rm", "-rf", "--", &dir_text]).timeout(300),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_session_has_its_own_place_and_a_repository_one_cache() {
        let home = Path::new("/home/pt-alice");
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_ne!(dir_of(home, one), dir_of(home, two));
        assert!(dir_of(home, one).starts_with("/home/pt-alice/pilottree/sessions"));
        let repository = pilottree_proto::session::Repository {
            node: Uuid::from_u128(9),
            ..Default::default()
        };
        let a = SessionSpec {
            id: one,
            repository: Some(repository.clone()),
            ..SessionSpec::default()
        };
        let b = SessionSpec {
            id: two,
            repository: Some(repository),
            ..SessionSpec::default()
        };
        assert_eq!(cache_of(home, &a, "target"), cache_of(home, &b, "target"));
        assert_ne!(
            cache_of(home, &a, "target"),
            cache_of(home, &SessionSpec::default(), "target")
        );
    }
}
