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
use pilottree_proto::turn::{
    Author, Changes, CheckResult, Deliver, Delivered, FileChange, Revert, valid_commit,
};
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

/// The person's own copy of a repository, which their sessions on it are
/// worktrees of.
#[must_use]
pub fn repo_of(home: &Path, node: Uuid) -> PathBuf {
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
    if !valid_ref(&spec.branch)
        || !(repository.base.is_empty() || valid_ref(&repository.base))
        || !(repository.from.is_empty() || valid_ref(&repository.from))
    {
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
        // Where its branch begins: the branch it is compared with — or,
        // for work taken over from someone, the branch they left.
        let base = if repository.from.is_empty() {
            base_ref(runner, user, &repo, &repository.base).await?
        } else {
            format!("refs/remotes/origin/{}", repository.from)
        };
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

// ───────────────────────── what a turn changed ─────────────────────────

/// The arguments that give `git` a name to commit under, where the Linux
/// user's own configuration has none: a person who set theirs keeps it.
/// Where the server names nobody either, the Linux user is the name — a
/// turn's changes are committed whoever made them.
async fn identity(
    runner: &Runner,
    user: &UserInfo,
    dir: &Path,
    author: Option<&Author>,
) -> Vec<String> {
    let own = run(runner, user, with(git(dir), &["config", "user.email"])).await;
    if own.is_ok_and(|email| !email.trim().is_empty()) {
        return Vec::new();
    }
    let (name, email) = match author.filter(|author| author.is_valid()) {
        Some(author) => (author.name.clone(), author.email.clone()),
        None => (user.name.clone(), format!("{}@localhost", user.name)),
    };
    vec![
        "-c".to_owned(),
        format!("user.name={name}"),
        "-c".to_owned(),
        format!("user.email={email}"),
    ]
}

/// `git -C dir <identity> <more>`.
fn git_as(dir: &Path, identity: &[String], more: &[&str]) -> Cmd {
    let mut argv = git(dir);
    argv.extend(identity.iter().cloned());
    with(argv, more)
}

/// The commit a working directory is at; empty when it has none yet.
pub async fn head(runner: &Runner, user: &UserInfo, dir: &Path) -> String {
    run(
        runner,
        user,
        with(git(dir), &["rev-parse", "--verify", "--quiet", "HEAD"]),
    )
    .await
    .map(|out| out.trim().to_owned())
    .ok()
    .filter(|name| valid_commit(name))
    .unwrap_or_default()
}

/// Whether the working directory holds changes that are in no commit.
pub async fn dirty(runner: &Runner, user: &UserInfo, dir: &Path) -> Result<bool, String> {
    let out = run(runner, user, with(git(dir), &["status", "--porcelain"])).await?;
    Ok(!out.trim().is_empty())
}

/// Commits everything changed in the working directory, if anything is.
/// The repository's own hooks are not run: this is a record of what was
/// done, and what must pass before it goes further is checked at delivery.
pub async fn commit_all(
    runner: &Runner,
    user: &UserInfo,
    dir: &Path,
    author: Option<&Author>,
    message: &str,
) -> Result<bool, String> {
    if !dirty(runner, user, dir).await? {
        return Ok(false);
    }
    run(runner, user, with(git(dir), &["add", "--all"]).timeout(120)).await?;
    let staged = runner
        .run(
            user,
            with(git(dir), &["diff", "--cached", "--quiet"]).timeout(120),
        )
        .await?;
    if staged.ok() {
        // Only what the repository ignores had changed.
        return Ok(false);
    }
    let identity = identity(runner, user, dir, author).await;
    run(
        runner,
        user,
        git_as(
            dir,
            &identity,
            &["commit", "--quiet", "--no-verify", "--file=-"],
        )
        .stdin(message.to_owned())
        .timeout(120),
    )
    .await?;
    Ok(true)
}

/// The files that differ between two commits, as `git diff --numstat -z`
/// and `git diff --name-status -z` list them.
fn files_of(numstat: &str, name_status: &str) -> Vec<FileChange> {
    let mut status = std::collections::BTreeMap::new();
    let mut parts = name_status.split('\0');
    while let (Some(letter), Some(path)) = (parts.next(), parts.next()) {
        let word = match letter.chars().next() {
            Some('A') => "added",
            Some('D') => "deleted",
            Some('R') => "renamed",
            _ => "modified",
        };
        status.insert(path, word);
    }
    numstat
        .split('\0')
        .filter_map(|entry| {
            let mut fields = entry.splitn(3, '\t');
            let (added, removed, path) = (fields.next()?, fields.next()?, fields.next()?);
            if path.is_empty() {
                return None;
            }
            Some(FileChange {
                path: path.to_owned(),
                status: (*status.get(path).unwrap_or(&"modified")).to_owned(),
                added: added.parse().unwrap_or(0),
                removed: removed.parse().unwrap_or(0),
                binary: added == "-",
            })
        })
        .collect()
}

/// The files and the patch between two commits (or a commit and `HEAD`).
async fn difference(
    runner: &Runner,
    user: &UserInfo,
    dir: &Path,
    from: &str,
    to: &str,
) -> Result<(Vec<FileChange>, String, bool), String> {
    let diff = |more: &[&str]| {
        let mut args = vec!["diff", "--no-color", "--no-renames", "--no-ext-diff"];
        args.extend(more);
        args.extend([from, to, "--"]);
        with(git(dir), &args).timeout(120)
    };
    let numstat = run(runner, user, diff(&["--numstat", "-z"])).await?;
    let names = run(runner, user, diff(&["--name-status", "-z"])).await?;
    let patch = run(runner, user, diff(&[])).await?;
    let truncated = patch.len() >= crate::exec::MAX_OUTPUT;
    Ok((files_of(&numstat, &names), patch, truncated))
}

/// What the working directory holds now that it did not at `base`: every
/// change is committed first, under `message`.
pub async fn turn_changes(
    runner: &Runner,
    user: &UserInfo,
    dir: &Path,
    author: Option<&Author>,
    base: &str,
    message: &str,
) -> Changes {
    let before = head(runner, user, dir).await;
    let mut changes = Changes {
        base: if valid_commit(base) {
            base.to_owned()
        } else {
            before.clone()
        },
        ..Changes::default()
    };
    if let Err(error) = commit_all(runner, user, dir, author, message).await {
        changes.error = error;
    }
    changes.head = head(runner, user, dir).await;
    if changes.base.is_empty() || changes.head.is_empty() || changes.base == changes.head {
        return changes;
    }
    match difference(runner, user, dir, &changes.base, &changes.head).await {
        Ok((files, patch, truncated)) => {
            changes.files = files;
            changes.patch = patch;
            changes.patch_truncated = truncated;
        }
        Err(error) if changes.error.is_empty() => changes.error = error,
        Err(_) => {}
    }
    changes
}

/// Undoes what the commits from `base` to `head` changed, as one new
/// commit on the session's branch. Nothing is left half done: where the
/// two cannot be reconciled, the working directory is put back as it was.
pub async fn revert(
    runner: &Runner,
    user: &UserInfo,
    dir: &Path,
    author: Option<&Author>,
    asked: &Revert,
    message: &str,
) -> Result<String, String> {
    if !valid_commit(&asked.base) || !valid_commit(&asked.head) || asked.base == asked.head {
        return Err("that turn changed nothing that can be undone".to_owned());
    }
    if dirty(runner, user, dir).await? {
        return Err(
            "the working directory holds changes that are in no commit yet; they would be mixed into the undoing"
                .to_owned(),
        );
    }
    let on_branch = runner
        .run(
            user,
            with(
                git(dir),
                &["merge-base", "--is-ancestor", &asked.head, "HEAD"],
            ),
        )
        .await?;
    if !on_branch.ok() {
        return Err("that turn's commits are not on this session's branch".to_owned());
    }
    let range = format!("{}..{}", asked.base, asked.head);
    let identity = identity(runner, user, dir, author).await;
    let reverted = runner
        .run(
            user,
            git_as(
                dir,
                &identity,
                &["revert", "--no-commit", "--no-edit", &range],
            )
            .timeout(300),
        )
        .await?;
    if !reverted.ok() {
        let conflicts = run(
            runner,
            user,
            with(git(dir), &["diff", "--name-only", "--diff-filter=U"]),
        )
        .await
        .unwrap_or_default();
        // Back to how it was, whichever of the two git needs.
        let _ = runner
            .run(user, with(git(dir), &["revert", "--abort"]).timeout(120))
            .await;
        let _ = runner
            .run(
                user,
                with(git(dir), &["reset", "--hard", "--quiet", "HEAD"]).timeout(120),
            )
            .await;
        let files: Vec<&str> = conflicts.lines().take(10).collect();
        return Err(if files.is_empty() {
            format!("it could not be undone: {}", reverted.reason())
        } else {
            format!(
                "later changes touch the same lines, in: {}. Nothing was changed.",
                files.join(", ")
            )
        });
    }
    let staged = runner
        .run(
            user,
            with(git(dir), &["diff", "--cached", "--quiet"]).timeout(120),
        )
        .await?;
    if staged.ok() {
        let _ = runner
            .run(user, with(git(dir), &["revert", "--quit"]).timeout(60))
            .await;
        return Err("nothing of that turn is left to undo".to_owned());
    }
    let committed = run(
        runner,
        user,
        git_as(
            dir,
            &identity,
            &["commit", "--quiet", "--no-verify", "--file=-"],
        )
        .stdin(message.to_owned())
        .timeout(120),
    )
    .await;
    // The sequencer's own notes, if it left any.
    let _ = runner
        .run(user, with(git(dir), &["revert", "--quit"]).timeout(60))
        .await;
    committed?;
    let made = head(runner, user, dir).await;
    if made.is_empty() {
        return Err("the commit that undoes it could not be read back".to_owned());
    }
    Ok(made)
}

/// Sends the session's own branch to where the code comes from, under its
/// own name, and returns the commit it was at. What the working directory
/// holds in no commit is not sent: whether it holds any is returned too.
pub async fn push_branch(
    runner: &Runner,
    user: &UserInfo,
    spec: &SessionSpec,
) -> Result<(String, bool), String> {
    let repository = spec
        .repository
        .as_ref()
        .ok_or("the session has no repository")?;
    if !valid_ref(&spec.branch) {
        return Err("that is not a branch's name".to_owned());
    }
    let repo = repo_of(&user.home, repository.node);
    if !exists(runner, user, &repo).await {
        return Err("the session's copy of the repository is not on this machine".to_owned());
    }
    let branch = format!("refs/heads/{}", spec.branch);
    let tip = format!("{branch}^{{commit}}");
    let head = run(
        runner,
        user,
        with(git(&repo), &["rev-parse", "--verify", "--quiet", &tip]),
    )
    .await
    .map(|out| out.trim().to_owned())
    .ok()
    .filter(|name| valid_commit(name))
    .ok_or("the session's branch is not in its copy of the repository")?;
    let both = format!("{branch}:{branch}");
    run(
        runner,
        user,
        with(git(&repo), &["push", "--quiet", "origin", &both]).timeout(FETCH_SECONDS),
    )
    .await
    .map_err(|error| {
        format!("the branch could not be sent to where the code comes from ({error})")
    })?;
    let left = dirty(runner, user, &dir_of(&user.home, spec.id))
        .await
        .unwrap_or(false);
    Ok((head, left))
}

// ───────────────────────── a delivery ─────────────────────────

fn delivery_dir(home: &Path, delivery: Uuid) -> PathBuf {
    home.join("pilottree/deliveries")
        .join(delivery.simple().to_string())
}

/// What a check is run with: nothing of the session — no secret, no
/// database — only what the node's setup gives every working directory.
pub struct CheckEnv {
    pub env: Vec<(String, String)>,
    /// Values that must not appear in what is kept of the output.
    pub masks: Vec<String>,
}

/// Merges the session's branch onto what its target is now, in a working
/// directory of its own; runs the checks there; and pushes the merge when
/// asked and nothing stands against it.
pub async fn deliver(
    runner: &Runner,
    user: &UserInfo,
    spec: &SessionSpec,
    asked: &Deliver,
    with_env: &CheckEnv,
    message: &str,
) -> Delivered {
    let mut report = Delivered {
        delivery: asked.delivery,
        run: asked.run,
        ..Delivered::default()
    };
    let Some(repository) = &spec.repository else {
        report.error = "the session has no repository: there is nothing to merge into".to_owned();
        return report;
    };
    if !valid_ref(&spec.branch) || !(asked.target.is_empty() || valid_ref(&asked.target)) {
        report.error = "that is not a branch's name".to_owned();
        return report;
    }
    let repo = repo_of(&user.home, repository.node);
    let work = dir_of(&user.home, spec.id);
    let tmp = delivery_dir(&user.home, asked.delivery);
    let tmp_text = tmp.to_string_lossy().into_owned();
    let outcome = deliver_in(
        runner,
        user,
        spec,
        asked,
        with_env,
        message,
        (&repo, &work, &tmp),
        &mut report,
    )
    .await;
    if let Err(error) = outcome {
        report.error = error;
    }
    // Whatever happened, the copy it was done in goes.
    let _ = runner
        .run(
            user,
            with(git(&repo), &["worktree", "remove", "--force", &tmp_text]).timeout(300),
        )
        .await;
    let _ = runner
        .run(user, Cmd::new(["rm", "-rf", "--", &tmp_text]).timeout(300))
        .await;
    let _ = runner
        .run(user, with(git(&repo), &["worktree", "prune"]))
        .await;
    report.bound();
    report
}

#[allow(clippy::too_many_arguments)]
async fn deliver_in(
    runner: &Runner,
    user: &UserInfo,
    spec: &SessionSpec,
    asked: &Deliver,
    with_env: &CheckEnv,
    message: &str,
    (repo, work, tmp): (&Path, &Path, &Path),
    report: &mut Delivered,
) -> Result<(), String> {
    let repository = spec.repository.as_ref().expect("checked by the caller");
    let tmp_text = tmp.to_string_lossy().into_owned();
    if !exists(runner, user, repo).await {
        return Err("the session's copy of the repository is not on this machine".to_owned());
    }
    run(
        runner,
        user,
        with(
            git(repo),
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

    let target_ref = base_ref(
        runner,
        user,
        repo,
        if asked.target.is_empty() {
            &repository.base
        } else {
            &asked.target
        },
    )
    .await?;
    report.target = target_ref
        .strip_prefix("refs/remotes/origin/")
        .unwrap_or(&target_ref)
        .to_owned();
    if !valid_ref(&report.target) {
        return Err("the branch to merge into has no usable name".to_owned());
    }
    let commit_of = |name: String| async move {
        run(
            runner,
            user,
            with(git(repo), &["rev-parse", "--verify", "--quiet", &name]),
        )
        .await
        .map(|out| out.trim().to_owned())
        .ok()
        .filter(|name| valid_commit(name))
    };
    let branch_ref = format!("refs/heads/{}", spec.branch);
    report.head = commit_of(format!("{branch_ref}^{{commit}}"))
        .await
        .ok_or("the session's branch is not in its copy of the repository")?;
    report.target_head = commit_of(format!("{target_ref}^{{commit}}"))
        .await
        .ok_or_else(|| {
            format!(
                "the branch `{}` is not where the code comes from",
                report.target
            )
        })?;
    if exists(runner, user, work).await {
        report.dirty = dirty(runner, user, work).await.unwrap_or(false);
    }
    if asked.merge && asked.expect_head != report.head {
        // Approved as it was then; it is not that any more.
        report.stale = true;
        return Ok(());
    }
    let merged_already = runner
        .run(
            user,
            with(
                git(repo),
                &[
                    "merge-base",
                    "--is-ancestor",
                    &report.head,
                    &report.target_head,
                ],
            ),
        )
        .await?;
    if merged_already.ok() {
        if asked.merge {
            // By an earlier run of this very delivery, whose answer was lost?
            let mark = format!("--grep=PilotTree-Delivery: {}", asked.delivery);
            let found = run(
                runner,
                user,
                with(
                    git(repo),
                    &[
                        "log",
                        "--merges",
                        "-1",
                        "--format=%H",
                        "--fixed-strings",
                        &mark,
                        &report.target_head,
                    ],
                ),
            )
            .await
            .unwrap_or_default();
            if valid_commit(found.trim()) {
                report.merged = found.trim().to_owned();
                return Ok(());
            }
        }
        return Err(format!(
            "the session's branch holds nothing that `{}` does not have already",
            report.target
        ));
    }

    // A copy of its own, at the target as it is now.
    let _ = runner
        .run(
            user,
            with(git(repo), &["worktree", "remove", "--force", &tmp_text]).timeout(300),
        )
        .await;
    let parent = tmp
        .parent()
        .expect("under the home")
        .to_string_lossy()
        .into_owned();
    run(runner, user, Cmd::new(["mkdir", "-p", &parent])).await?;
    run(
        runner,
        user,
        with(
            git(repo),
            &[
                "worktree",
                "add",
                "--quiet",
                "--detach",
                &tmp_text,
                &report.target_head,
            ],
        )
        .timeout(300),
    )
    .await
    .map_err(|error| format!("a clean copy could not be made ({error})"))?;

    let identity = identity(runner, user, tmp, spec.author.as_ref()).await;
    let merged = runner
        .run(
            user,
            git_as(
                tmp,
                &identity,
                &[
                    "merge",
                    "--no-ff",
                    "--no-edit",
                    "--no-verify",
                    "-m",
                    message,
                    &report.head,
                ],
            )
            .timeout(300),
        )
        .await?;
    if !merged.ok() {
        let conflicts = run(
            runner,
            user,
            with(git(tmp), &["diff", "--name-only", "--diff-filter=U"]),
        )
        .await
        .unwrap_or_default();
        report.conflicts = conflicts.lines().map(str::to_owned).collect();
        if report.conflicts.is_empty() {
            return Err(format!("the merge could not be made: {}", merged.reason()));
        }
        return Ok(());
    }
    let (files, patch, truncated) =
        difference(runner, user, tmp, &report.target_head, "HEAD").await?;
    report.files = files;
    report.patch = patch;
    report.patch_truncated = truncated;

    let mut passed = true;
    for check in asked.checks.iter().take(pilottree_proto::turn::MAX_CHECKS) {
        if !check.is_valid() {
            continue;
        }
        let seconds = match check.timeout_seconds {
            0 => 600,
            given => u64::from(given),
        };
        let mut cmd = Cmd::new(["sh", "-c", &check.command])
            .cwd(tmp)
            .timeout(seconds)
            .env("CI", "true")
            .env("PILOTTREE_DELIVERY", &asked.delivery.to_string());
        for (name, value) in &with_env.env {
            cmd = cmd.env(name, value);
        }
        let started = std::time::Instant::now();
        let out = runner.run(user, cmd).await;
        let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (ok, exit, output) = match out {
            Ok(out) => {
                let mut text = out.stdout;
                if !out.stderr.is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&out.stderr);
                }
                (out.status == 0, out.status, text)
            }
            Err(error) => (false, -1, error),
        };
        passed &= ok;
        report.checks.push(CheckResult {
            name: check.name.clone(),
            ok,
            exit,
            millis,
            output: super::mask::mask_text(&with_env.masks, &output),
            truncated: false,
        });
    }
    if !asked.merge || (asked.required && !passed) {
        return Ok(());
    }
    let made = head(runner, user, tmp).await;
    let to = format!("HEAD:refs/heads/{}", report.target);
    run(
        runner,
        user,
        with(git(tmp), &["push", "--quiet", "origin", &to]).timeout(FETCH_SECONDS),
    )
    .await
    .map_err(|error| {
        format!("the merge was made but could not be sent to where the code comes from ({error})")
    })?;
    report.merged = made;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_of_a_change_are_read_as_git_lists_them() {
        let numstat =
            "3\t1\tsrc/main.rs\x00-\t-\tlogo.png\x000\t7\told name.txt\x0012\t0\tnew\tfile.md\x00";
        let names = "M\0src/main.rs\0A\0logo.png\0D\0old name.txt\0A\0new\tfile.md\0";
        let files = files_of(numstat, names);
        assert_eq!(files.len(), 4);
        assert_eq!(
            files[0],
            FileChange {
                path: "src/main.rs".to_owned(),
                status: "modified".to_owned(),
                added: 3,
                removed: 1,
                binary: false,
            }
        );
        assert!(files[1].binary && files[1].status == "added" && files[1].added == 0);
        assert_eq!((files[2].status.as_str(), files[2].removed), ("deleted", 7));
        // A name may hold anything but the separator.
        assert_eq!(files[3].path, "new\tfile.md");
        assert!(files_of("", "").is_empty());
    }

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
