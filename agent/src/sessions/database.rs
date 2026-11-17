//! A development database for each session: its own, with a role of its
//! own, in a PostgreSQL the machine's configuration points at. No session
//! can open another's.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio_postgres::{Client, Config, NoTls};
use uuid::Uuid;

/// What a session needs to reach its database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Database {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub user: String,
    pub password: String,
}

impl Database {
    #[must_use]
    pub fn url(&self) -> String {
        format!(
            "postgres://{}:{}@{}:{}/{}",
            self.user, self.password, self.host, self.port, self.name
        )
    }
}

/// The database and the role of a session: both the same name.
#[must_use]
pub fn name_of(id: Uuid) -> String {
    format!("pt_s_{}", id.simple())
}

/// The role's password. Derived from the agent's own key, so that it need
/// not be kept anywhere and is the same after a restart.
#[must_use]
pub fn password_of(key: &[u8; 32], id: Uuid) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length is a key");
    mac.update(b"pilottree session database 1\n");
    mac.update(id.as_bytes());
    data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes()[..20])
}

async fn connect(admin_url: &str) -> Result<(Client, Config), String> {
    let config: Config = admin_url
        .trim()
        .parse()
        .map_err(|_| "the address of the sessions' PostgreSQL is not one".to_owned())?;
    let (client, connection) = config
        .connect(NoTls)
        .await
        .map_err(|error| format!("the sessions' PostgreSQL cannot be reached: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((client, config))
}

fn sql(error: tokio_postgres::Error) -> String {
    format!("the sessions' PostgreSQL refused: {error}")
}

/// Makes the session's database and role if they are not there.
pub async fn ensure(admin_url: &str, id: Uuid, key: &[u8; 32]) -> Result<Database, String> {
    let (client, config) = connect(admin_url).await?;
    let name = name_of(id);
    let password = password_of(key, id);
    // The name is hexadecimal and the password too: neither needs quoting,
    // and neither can be anything else.
    let has_role = client
        .query_opt("SELECT 1 FROM pg_roles WHERE rolname = $1", &[&name])
        .await
        .map_err(sql)?
        .is_some();
    let verb = if has_role { "ALTER" } else { "CREATE" };
    client
        .batch_execute(&format!("{verb} ROLE {name} LOGIN PASSWORD '{password}'"))
        .await
        .map_err(sql)?;
    let has_database = client
        .query_opt("SELECT 1 FROM pg_database WHERE datname = $1", &[&name])
        .await
        .map_err(sql)?
        .is_some();
    if !has_database {
        client
            .batch_execute(&format!("CREATE DATABASE {name} OWNER {name}"))
            .await
            .map_err(sql)?;
    }
    // By default anyone may connect to any database: not to this one.
    client
        .batch_execute(&format!("REVOKE CONNECT ON DATABASE {name} FROM PUBLIC"))
        .await
        .map_err(sql)?;

    let host = config
        .get_hosts()
        .first()
        .map(|host| match host {
            tokio_postgres::config::Host::Tcp(host) => host.clone(),
            tokio_postgres::config::Host::Unix(path) => path.to_string_lossy().into_owned(),
        })
        .unwrap_or_else(|| "localhost".to_owned());
    Ok(Database {
        host,
        port: config.get_ports().first().copied().unwrap_or(5432),
        name: name.clone(),
        user: name,
        password,
    })
}

/// Removes the session's database and role, with everything in them.
pub async fn remove(admin_url: &str, id: Uuid) -> Result<(), String> {
    let (client, _) = connect(admin_url).await?;
    let name = name_of(id);
    client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await
        .map_err(sql)?;
    client
        .batch_execute(&format!("DROP ROLE IF EXISTS {name}"))
        .await
        .map_err(sql)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_has_its_own_name_and_password() {
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_ne!(name_of(one), name_of(two));
        assert!(
            name_of(one)
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        );
        assert!(name_of(one).len() <= 63);
        let key = [7u8; 32];
        assert_ne!(password_of(&key, one), password_of(&key, two));
        // The same after a restart, and nobody else's agent derives it.
        assert_eq!(password_of(&key, one), password_of(&key, one));
        assert_ne!(password_of(&key, one), password_of(&[8u8; 32], one));
        assert!(
            password_of(&key, one)
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
    }

    /// Against the tests' PostgreSQL, when there is one.
    #[tokio::test]
    async fn a_session_cannot_open_anothers_database() {
        let Ok(admin) = std::env::var("PILOTTREE_TEST_DATABASE_URL") else {
            return;
        };
        let key = [3u8; 32];
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let first = ensure(&admin, one, &key).await.unwrap();
        // Asking again changes nothing.
        assert_eq!(ensure(&admin, one, &key).await.unwrap(), first);
        let second = ensure(&admin, two, &key).await.unwrap();

        let (client, _) = connect(&first.url()).await.unwrap();
        client
            .batch_execute("CREATE TABLE note (body text)")
            .await
            .unwrap();
        // The second session's role, pointed at the first one's database.
        let trespass = Database {
            name: first.name.clone(),
            ..second.clone()
        };
        let refused = connect(&trespass.url()).await.unwrap_err();
        assert!(refused.contains("cannot be reached"), "{refused}");
        drop(client);

        remove(&admin, one).await.unwrap();
        remove(&admin, two).await.unwrap();
        assert!(connect(&first.url()).await.is_err());
        // Removing what is not there is not an error.
        remove(&admin, one).await.unwrap();
    }
}
