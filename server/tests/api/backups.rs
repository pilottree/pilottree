//! Backup and restore: what is put back is what was there, on a host that
//! has never seen it; and a file that is not a backup changes nothing.

use std::collections::BTreeMap;

use pilottree_proto::message::UpdateMode;
use pilottree_server::backup::{self, BackupError, Kind, Lock, Unlock};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool};
use time::Duration;
use uuid::Uuid;

use crate::agents::{connect, enrolled};
use crate::harness::{BACKUP_PASSPHRASE, Client, TestApp};

/// Every table's content, reduced to one value a table.
async fn fingerprint(pool: &PgPool) -> BTreeMap<String, String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind = 'r' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut prints = BTreeMap::new();
    for table in tables {
        let print: String = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*)::text || ' rows ' || COALESCE(md5(string_agg(t::text, E'\\n' ORDER BY t::text)), '')
             FROM \"{table}\" t"
        )))
        .fetch_one(pool)
        .await
        .unwrap();
        prints.insert(table, print);
    }
    prints
}

fn passphrase() -> Unlock {
    Unlock::Passphrase(BACKUP_PASSPHRASE.to_owned())
}

#[tokio::test]
async fn a_backup_restores_on_a_clean_host_and_everything_is_as_it_was() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let folder = owner.node(root, "folder", "shop").await;
    let (mut eve, _) = app.join(&mut owner, "eve", &["member"]).await;
    owner
        .grant(
            folder,
            ("role", app.role_id("member").await),
            "read",
            "allow",
        )
        .await
        .ok();
    // An agent, connected: its key is in the database, the server's in the data directory.
    let (node, agent_id, identity, link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    drop(link);
    // Something in the data directory besides the keys.
    let data_dir = app.state.config.data_dir.clone();
    std::fs::create_dir_all(data_dir.join("docs/handbook")).unwrap();
    std::fs::write(data_dir.join("docs/handbook/first.md"), "kept\n").unwrap();

    // Made from the console, by a platform administrator who confirmed who they are.
    eve.post("/api/v1/admin/backups", json!({}))
        .await
        .refused(403, "not_platform_admin");
    owner.reauth(&olivia).await;
    let made = owner.post("/api/v1/admin/backups", json!({})).await.ok();
    assert_eq!(made["kind"], "manual");
    let listed = owner.get("/api/v1/admin/backups").await.ok();
    assert_eq!(listed["encrypted_with"], "passphrase");
    assert_eq!(listed["backups"][0]["name"], made["name"]);
    let from_console = app
        .state
        .config
        .backup_dir
        .join(made["name"].as_str().unwrap());
    assert!(from_console.exists());

    // And one made directly, so that what the database held at that very
    // moment is known: nothing is written between the two lines below.
    let before = fingerprint(&app.pool).await;
    let lock = Lock::Passphrase(BACKUP_PASSPHRASE.to_owned());
    let later = app.now() + Duration::seconds(5);
    let (file, _) = backup::create(&app.pool, &app.state.config, &lock, Kind::Manual, later)
        .await
        .unwrap();
    // The file says nothing to someone without the passphrase.
    let bytes = std::fs::read(&file).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1"));
    for secret in ["olivia", "web-1", "master.key"] {
        assert!(
            !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{secret}"
        );
    }

    // What is not a backup, or not ours to open, changes nothing.
    let wrong = Unlock::Passphrase("not the passphrase".to_owned());
    assert!(matches!(
        TestApp::restored(&file, wrong).await,
        Err(BackupError::WrongKey)
    ));
    let damaged = file.with_extension("damaged");
    let mut altered = bytes.clone();
    let middle = altered.len() / 2;
    altered[middle] ^= 0x40;
    std::fs::write(&damaged, &altered).unwrap();
    let (untouched, config) = TestApp::empty().await;
    assert!(
        backup::restore(&untouched, &config, &damaged, passphrase())
            .await
            .is_err()
    );
    std::fs::write(&damaged, b"just some text").unwrap();
    assert!(matches!(
        backup::restore(&untouched, &config, &damaged, passphrase()).await,
        Err(BackupError::NotABackup(_))
    ));
    assert!(fingerprint(&untouched).await.is_empty());
    // A server that already holds something is not restored over.
    assert!(matches!(
        backup::restore(&app.pool, &app.state.config, &file, passphrase()).await,
        Err(BackupError::NotEmpty("the database"))
    ));
    std::fs::create_dir_all(&config.data_dir).unwrap();
    std::fs::write(config.data_dir.join("something"), "here").unwrap();
    assert!(matches!(
        backup::restore(&untouched, &config, &file, passphrase()).await,
        Err(BackupError::NotEmpty("the data directory"))
    ));

    // The clean host.
    let restored = TestApp::restored(&file, passphrase()).await.unwrap();
    let mut after = fingerprint(&restored.pool).await;
    let mut expected = before.clone();
    // Nobody is signed in on the restored server; everything else is the same.
    for emptied in ["login_session", "passkey_ceremony"] {
        expected.insert(emptied.to_owned(), "0 rows ".to_owned());
    }
    // Not content: which migrations ran, and a counter that every start of
    // a server moves on.
    for bookkeeping in ["_sqlx_migrations", "authz_epoch"] {
        expected.remove(bookkeeping);
        after.remove(bookkeeping);
    }
    assert_eq!(after, expected);
    let restored_dir = &restored.state.config.data_dir;
    assert_eq!(
        std::fs::read_to_string(restored_dir.join("docs/handbook/first.md")).unwrap(),
        "kept\n"
    );
    assert_eq!(
        std::fs::read(restored_dir.join("keys/master.key")).unwrap(),
        std::fs::read(data_dir.join("keys/master.key")).unwrap()
    );
    let chain = {
        let mut conn = restored.pool.acquire().await.unwrap();
        pilottree_server::events::verify(&mut conn).await.unwrap()
    };
    assert_eq!(chain.broken_at, None);

    // People sign in as before: same password, same authenticator app (its
    // secret is readable again because the master key came along).
    owner.get("/api/v1/me").await.ok();
    // (The restored server's clock starts over in this test; time itself does not.)
    restored.advance(app.now() - restored.now() + Duration::minutes(1));
    let mut again = Client::sign_in(&restored, &olivia).await;
    let tree = again.get("/api/v1/tree").await.ok();
    let names: Vec<&str> = tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|node| node["name"].as_str())
        .collect();
    assert!(
        names.contains(&"shop") && names.contains(&"web-1"),
        "{names:?}"
    );
    let effective = again
        .simulated(
            crate::id(&eve.get("/api/v1/me").await.ok()["id"]),
            folder,
            false,
            "read",
        )
        .await;
    assert_eq!(effective, "allow");

    // The agent reconnects with the key it has, to the server it knew, without enrolling again.
    let new_url = restored.listen().await;
    let mut moved = identity.clone();
    moved.server_url = new_url;
    let (_link, welcome) = connect(&moved, "1.0.0", UpdateMode::Off).await.unwrap();
    assert_eq!(welcome.agent_id, agent_id);
    let seen = again.get(&format!("/api/v1/nodes/{node}/agent")).await.ok();
    assert_eq!(seen["agent"]["status"], "online");

    // Deleting a backup: only one that is one, only by name.
    again.reauth(&olivia).await;
    // The server's own key is one directory over from its backups; a file
    // beside the backups is not a backup either.
    let key = restored.state.config.data_dir.join("keys/master.key");
    let note = restored.state.config.backup_dir.join("notes.txt");
    std::fs::create_dir_all(&restored.state.config.backup_dir).unwrap();
    std::fs::write(&note, "not a backup").unwrap();
    for name in ["..%2Fdata%2Fkeys%2Fmaster.key", "notes.txt"] {
        again
            .delete(&format!("/api/v1/admin/backups/{name}"))
            .await
            .refused(404, "not_found");
    }
    assert!(key.exists() && note.exists());
    owner.reauth(&olivia).await;
    owner
        .delete(&format!(
            "/api/v1/admin/backups/{}",
            made["name"].as_str().unwrap()
        ))
        .await
        .ok();
    assert!(!from_console.exists() && file.exists());
    let left = owner.get("/api/v1/admin/backups").await.ok();
    assert_eq!(left["backups"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn an_older_backup_is_brought_to_this_versions_schema() {
    // A server as it was after the first migration only.
    let (old, old_config) = TestApp::empty().await;
    pilottree_server::MIGRATOR.run_to(1, &old).await.unwrap();
    sqlx::query(
        "INSERT INTO account (username, display_name, password_hash, status) VALUES ('ada', 'Ada', 'x', 'active')",
    )
    .execute(&old)
    .await
    .unwrap();
    let lock = Lock::Passphrase(BACKUP_PASSPHRASE.to_owned());
    let now = time::OffsetDateTime::now_utc();
    let (file, manifest) = backup::create(&old, &old_config, &lock, Kind::Manual, now)
        .await
        .unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert!(manifest.tables.iter().all(|table| table.name != "agent"));

    let restored = TestApp::restored(&file, passphrase()).await.unwrap();
    let ada: i64 = sqlx::query_scalar("SELECT count(*) FROM account WHERE username = 'ada'")
        .fetch_one(&restored.pool)
        .await
        .unwrap();
    assert_eq!(ada, 1);
    // The tables later versions added are there, and the built-in definitions of this one.
    let latest = pilottree_server::MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max();
    let applied: Option<i64> = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&restored.pool)
        .await
        .unwrap();
    assert_eq!(applied, latest);
    let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM node_type WHERE hosts_agent")
        .fetch_one(&restored.pool)
        .await
        .unwrap();
    assert_eq!(hosts, 1);
    // Nothing is owed to a database that is up to date, or that is new.
    assert!(!backup::owed_before_migrating(&restored.pool).await.unwrap());
    assert!(backup::owed_before_migrating(&old).await.unwrap());
    let (fresh, _) = TestApp::empty().await;
    assert!(!backup::owed_before_migrating(&fresh).await.unwrap());
}

#[tokio::test]
async fn scheduled_backups_are_made_when_due_and_only_so_many_are_kept() {
    let app = TestApp::new().await;
    app.set_up().await;
    let scheduled = || {
        backup::list(&app.state.config.backup_dir)
            .into_iter()
            .filter(|backup| backup.kind == Kind::Scheduled)
            .count()
    };
    // Off until someone turns it on.
    pilottree_server::api::backups::scheduled(&app.state)
        .await
        .unwrap();
    assert_eq!(scheduled(), 0);

    app.setting("backup_interval_hours", 24).await;
    app.setting("backup_keep", 2).await;
    let events = app.events().await;
    pilottree_server::api::backups::scheduled(&app.state)
        .await
        .unwrap();
    pilottree_server::api::backups::scheduled(&app.state)
        .await
        .unwrap();
    assert_eq!(scheduled(), 1);
    assert_eq!(app.event_types_since(events).await, ["backup.created"]);
    for _ in 0..3 {
        app.advance(Duration::hours(25));
        pilottree_server::api::backups::scheduled(&app.state)
            .await
            .unwrap();
    }
    assert_eq!(scheduled(), 2);
}

// ───────────────────────── a second place: a bucket ─────────────────────────

/// A bucket of its own in the tests' S3-compatible storage — one that
/// checks every request's signature.
async fn bucket() -> Option<pilottree_server::s3::S3> {
    let var = |name: &str| std::env::var(format!("PILOTTREE_TEST_S3_{name}")).ok();
    let Some(endpoint) = var("ENDPOINT") else {
        eprintln!(
            "no S3 storage for the tests (PILOTTREE_TEST_S3_ENDPOINT): the bucket was not tried"
        );
        return None;
    };
    let config = pilottree_server::s3::S3Config {
        endpoint,
        bucket: format!("pt-test-{}", Uuid::new_v4().simple()),
        region: "us-east-1".to_owned(),
        prefix: "pilottree/backups".to_owned(),
        access_key_id: var("ACCESS_KEY_ID").unwrap(),
        secret_access_key: var("SECRET_ACCESS_KEY").unwrap(),
        path_style: true,
    };
    let bucket = pilottree_server::s3::S3::new(config).unwrap();
    bucket.create_bucket().await.unwrap();
    Some(bucket)
}

#[tokio::test]
async fn the_bucket_takes_a_file_gives_it_back_and_refuses_a_wrong_key() {
    use pilottree_server::s3::{S3, S3Error};
    let Some(bucket) = bucket().await else { return };
    let dir = std::env::temp_dir().join(format!("pt-s3-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    // Larger than one read, and nothing like text.
    let content: Vec<u8> = (0..700_000u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(dir.join("up"), &content).unwrap();

    assert_eq!(bucket.list().await.unwrap(), []);
    bucket
        .put_file("one.tar.gz.age", &dir.join("up"))
        .await
        .unwrap();
    bucket
        .put_file("two with a space+plus.age", &dir.join("up"))
        .await
        .unwrap();
    let mut listed = bucket.list().await.unwrap();
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<(&str, u64)> = listed
        .iter()
        .map(|object| (object.name.as_str(), object.size))
        .collect();
    assert_eq!(
        names,
        [
            ("one.tar.gz.age", 700_000),
            ("two with a space+plus.age", 700_000)
        ]
    );

    bucket
        .get_file("two with a space+plus.age", &dir.join("down"))
        .await
        .unwrap();
    assert_eq!(std::fs::read(dir.join("down")).unwrap(), content);
    // What is not there is said to be not there, and leaves no file behind.
    let missing = bucket
        .get_file("three.age", &dir.join("nothing"))
        .await
        .unwrap_err();
    assert!(
        matches!(missing, S3Error::Refused { status: 404, .. }),
        "{missing}"
    );
    assert!(!dir.join("nothing").exists());

    bucket.delete("one.tar.gz.age").await.unwrap();
    // Deleting what is gone is not an error.
    bucket.delete("one.tar.gz.age").await.unwrap();
    assert_eq!(bucket.list().await.unwrap().len(), 1);

    // The same bucket with the wrong secret: every request is refused. So
    // the storage does check the signatures the tests above passed.
    let mut wrong = bucket.config().clone();
    wrong.secret_access_key = "not-the-secret".to_owned();
    let wrong = S3::new(wrong).unwrap();
    for refused in [
        wrong.list().await.map(|_| ()),
        // Refused as what it is, though the storage hangs up on a large
        // upload it will not take rather than answer it.
        wrong.put_file("x.age", &dir.join("up")).await,
        wrong
            .get_file("two with a space+plus.age", &dir.join("stolen"))
            .await,
        wrong.delete("two with a space+plus.age").await,
    ] {
        assert!(
            matches!(refused, Err(S3Error::Refused { status: 403, .. })),
            "{refused:?}"
        );
    }
    assert_eq!(bucket.list().await.unwrap().len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_backup_is_copied_to_the_bucket_and_can_be_restored_from_there_alone() {
    let Some(bucket) = bucket().await else { return };
    let app = TestApp::with_bucket(bucket.config().clone()).await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    owner.node(root, "folder", "kept in the bucket").await;

    owner.reauth(&olivia).await;
    let before = app.events().await;
    let made = owner.post("/api/v1/admin/backups", json!({})).await.ok();
    assert_eq!(
        (made["in_directory"].clone(), made["in_bucket"].clone()),
        (json!(true), json!(true))
    );
    let name = made["name"].as_str().unwrap().to_owned();
    assert_eq!(app.event_types_since(before).await, ["backup.created"]);
    let copies = bucket.list().await.unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].name, name);
    let listed = owner.get("/api/v1/admin/backups").await.ok();
    assert_eq!(
        listed["bucket"]["location"],
        format!("s3://{}/pilottree/backups/", bucket.config().bucket)
    );
    assert_eq!(listed["bucket"]["error"], Value::Null);

    // The server and its disk are lost: what the bucket has is enough.
    let local = app.state.config.backup_dir.join(&name);
    let size = std::fs::metadata(&local).unwrap().len();
    assert_eq!(copies[0].size, size);
    std::fs::remove_file(&local).unwrap();
    let listed = owner.get("/api/v1/admin/backups").await.ok();
    assert_eq!(listed["backups"][0]["name"], json!(name));
    assert_eq!(
        (
            listed["backups"][0]["in_directory"].clone(),
            listed["backups"][0]["in_bucket"].clone()
        ),
        (json!(false), json!(true))
    );
    let dir = std::env::temp_dir().join(format!("pt-s3-restore-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    bucket.get_file(&name, &dir.join(&name)).await.unwrap();
    let restored = TestApp::restored(
        &dir.join(&name),
        Unlock::Passphrase(BACKUP_PASSPHRASE.to_owned()),
    )
    .await
    .unwrap();
    // The restored server's clock starts over; the authenticator's does not.
    restored.advance(app.now() - restored.now() + Duration::minutes(1));
    let mut again = Client::sign_in(&restored, &olivia).await;
    let tree = again.get("/api/v1/tree").await.ok();
    assert!(
        tree["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["name"] == "kept in the bucket")
    );
    std::fs::remove_dir_all(dir).unwrap();

    // Deleting a backup deletes its copy.
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/admin/backups/{name}"))
        .await
        .ok();
    assert_eq!(bucket.list().await.unwrap(), []);
    owner
        .delete(&format!("/api/v1/admin/backups/{name}"))
        .await
        .refused(404, "not_found");
}

#[tokio::test]
async fn a_bucket_that_cannot_be_reached_does_not_cost_the_backup_and_is_said() {
    let Some(bucket) = bucket().await else { return };
    let mut unreachable = bucket.config().clone();
    unreachable.secret_access_key = "not-the-secret".to_owned();
    let app = TestApp::with_bucket(unreachable).await;
    let (mut owner, olivia) = app.set_up().await;

    owner.reauth(&olivia).await;
    let before = app.events().await;
    let made = owner.post("/api/v1/admin/backups", json!({})).await.ok();
    // The backup is made, here ...
    assert_eq!(made["in_directory"], true);
    assert!(
        app.state
            .config
            .backup_dir
            .join(made["name"].as_str().unwrap())
            .exists()
    );
    // ... and that its copy is not there is recorded, and told to the
    // administrators.
    assert_eq!(
        app.event_types_since(before).await,
        ["backup.created", "backup.upload_failed"]
    );
    let told = owner.get("/api/v1/me/notifications").await.ok();
    assert_eq!(
        told["notifications"][0]["event"]["type"],
        "backup.upload_failed"
    );
    let listed = owner.get("/api/v1/admin/backups").await.ok();
    assert!(
        listed["bucket"]["error"]
            .as_str()
            .unwrap()
            .contains("refused")
    );
    assert_eq!(listed["backups"][0]["in_bucket"], Value::Null);
    assert_eq!(bucket.list().await.unwrap(), []);
    // It is not deleted while nobody can tell whether a copy remains.
    owner
        .delete(&format!(
            "/api/v1/admin/backups/{}",
            made["name"].as_str().unwrap()
        ))
        .await
        .refused(409, "bucket_unreachable");
}

#[tokio::test]
async fn the_schedule_keeps_as_many_in_the_bucket_as_on_disk() {
    let Some(bucket) = bucket().await else { return };
    let app = TestApp::with_bucket(bucket.config().clone()).await;
    let (_owner, _) = app.set_up().await;
    app.setting("backup_interval_hours", 1).await;
    app.setting("backup_keep", 2).await;
    for _ in 0..4 {
        pilottree_server::api::backups::scheduled(&app.state)
            .await
            .unwrap();
        app.advance(Duration::minutes(61));
    }
    let on_disk = pilottree_server::backup::list(&app.state.config.backup_dir);
    assert_eq!(on_disk.len(), 2);
    let mut copies: Vec<String> = bucket
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|copy| copy.name)
        .collect();
    copies.sort();
    let mut names: Vec<String> = on_disk.into_iter().map(|backup| backup.name).collect();
    names.sort();
    assert_eq!(copies, names);
}
