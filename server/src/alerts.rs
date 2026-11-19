//! Alerts from the monitoring a project already has, and the incidents
//! they open. PilotTree watches nothing itself (SPEC §19): a monitoring
//! tool is given an address and a token, and what it sends is matched to
//! a node, kept, and — where the source says so — opens an incident and
//! tells whoever manages the node.
//!
//! Two shapes are understood: PilotTree's own plain one, and the webhook
//! of Prometheus' Alertmanager.

use pilottree_core::authz::{AccountId, Actor, Effect, NODE_MANAGE, NodeId, Request, Snapshot};
use pilottree_core::builtin::event;
use pilottree_proto::turn::{clip, one_line};
use serde_json::{Map, Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::{Permit, Via};
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::state::AppState;

/// What a token for sending alerts begins with: told apart from an API
/// token at a glance, and by the server before it looks anything up.
pub const TOKEN_PREFIX: &str = "pth_";
/// The most alerts taken from one message.
const MAX_ALERTS: usize = 200;

/// One alert, as it came in.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Incoming {
    pub key: String,
    pub title: String,
    pub severity: String,
    pub firing: bool,
    pub description: String,
    pub url: String,
    pub labels: Map<String, Value>,
    /// What it may be about, the likeliest first.
    pub hints: Vec<String>,
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn labels(value: &Value) -> Map<String, Value> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| value.is_string())
        .take(40)
        .map(|(key, value)| (clip(key, 200).to_owned(), json!(clip(text(value), 200))))
        .collect()
}

fn link(value: &Value) -> String {
    let url = text(value);
    if (url.starts_with("https://") || url.starts_with("http://")) && url.len() <= 500 {
        url.to_owned()
    } else {
        String::new()
    }
}

/// `host:9100` and `http://host:9100/metrics` are about `host`.
fn host_of(instance: &str) -> &str {
    let rest = instance
        .split_once("://")
        .map_or(instance, |(_, rest)| rest);
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn resolved(status: &Value) -> bool {
    matches!(text(status), "resolved" | "ok" | "up" | "recovered")
}

/// The alerts a message holds, in either shape; or why it holds none.
pub fn parse(payload: &Value) -> Result<Vec<Incoming>, &'static str> {
    // Alertmanager's webhook: a group of alerts with labels and annotations.
    if let Some(alerts) = payload["alerts"].as_array() {
        return Ok(alerts
            .iter()
            .take(MAX_ALERTS)
            .filter_map(|alert| {
                let (tags, notes) = (&alert["labels"], &alert["annotations"]);
                let name = text(&tags["alertname"]);
                let title = [text(&notes["summary"]), text(&notes["title"]), name]
                    .into_iter()
                    .find(|candidate| !candidate.trim().is_empty())?;
                let key = match text(&alert["fingerprint"]) {
                    "" => format!("{name}/{}", text(&tags["instance"])),
                    fingerprint => fingerprint.to_owned(),
                };
                let hints = [
                    "pilottree_node",
                    "node",
                    "service",
                    "container",
                    "instance",
                    "job",
                ]
                .into_iter()
                .map(|label| text(&tags[label]))
                .filter(|hint| !hint.is_empty())
                .flat_map(|hint| [hint.to_owned(), host_of(hint).to_owned()])
                .collect();
                Some(Incoming {
                    key: clip(&key, 300).to_owned(),
                    title: one_line(title),
                    severity: clip(text(&tags["severity"]), 40).to_owned(),
                    firing: !resolved(&alert["status"]),
                    description: clip(text(&notes["description"]), 2000).to_owned(),
                    url: link(&alert["generatorURL"]),
                    labels: labels(tags),
                    hints,
                })
            })
            .collect());
    }
    let title = one_line(text(&payload["title"]));
    let key = match text(&payload["key"]) {
        "" => title.clone(),
        key => clip(key, 300).to_owned(),
    };
    if key.is_empty() {
        return Err("an alert has a title, or a key that names it");
    }
    let tags = labels(&payload["labels"]);
    let mut hints = vec![text(&payload["node"]).to_owned()];
    hints.extend(
        [
            "pilottree_node",
            "node",
            "service",
            "container",
            "instance",
            "host",
        ]
        .into_iter()
        .filter_map(|label| tags.get(label).and_then(Value::as_str))
        .flat_map(|hint| [hint.to_owned(), host_of(hint).to_owned()]),
    );
    hints.retain(|hint| !hint.is_empty());
    Ok(vec![Incoming {
        title: if title.is_empty() { key.clone() } else { title },
        key,
        severity: clip(text(&payload["severity"]), 40).to_owned(),
        firing: !resolved(&payload["status"]),
        description: clip(text(&payload["description"]), 2000).to_owned(),
        url: link(&payload["url"]),
        labels: tags,
        hints,
    }])
}

/// The node an alert is about, from what it says: a node's id, its path,
/// its name when only one node has it, something found on a machine that
/// a node stands for — a container, a unit, a domain — or a machine's
/// own name.
pub async fn node_for(conn: &mut PgConnection, hints: &[String]) -> ApiResult<Option<Uuid>> {
    if hints.is_empty() {
        return Ok(None);
    }
    let paths = crate::tools::paths(&mut *conn).await?;
    for hint in hints {
        let hint = hint.trim().trim_matches('/');
        if hint.is_empty() {
            continue;
        }
        if let Ok(id) = hint.parse::<Uuid>() {
            if paths.iter().any(|(node, _, _)| *node == id) {
                return Ok(Some(id));
            }
            continue;
        }
        let by_path = paths.iter().find(|(_, path, _)| {
            path == hint || path.split_once('/').is_some_and(|(_, rest)| rest == hint)
        });
        if let Some((node, _, _)) = by_path {
            return Ok(Some(*node));
        }
        let mut named = paths
            .iter()
            .filter(|(_, _, row)| row.get::<String, _>("name") == hint);
        if let (Some((node, _, _)), None) = (named.next(), named.next()) {
            return Ok(Some(*node));
        }
        let found: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT node_id FROM discovery_item
             WHERE node_id IS NOT NULL
               AND (key = $1 OR name = $1 OR facts -> 'containers' ? $1 OR facts -> 'domains' ? $1)
             LIMIT 2",
        )
        .bind(hint)
        .fetch_all(&mut *conn)
        .await?;
        if let [node] = found.as_slice() {
            return Ok(Some(*node));
        }
        let machines: Vec<Uuid> = sqlx::query_scalar(
            "SELECT a.node_id FROM agent a LEFT JOIN agent_inventory i ON i.agent_id = a.id
             WHERE a.node_id IS NOT NULL AND (a.name = $1 OR i.data -> 'host' ->> 'hostname' = $1) LIMIT 2",
        )
        .bind(hint)
        .fetch_all(&mut *conn)
        .await?;
        if let [node] = machines.as_slice() {
            return Ok(Some(*node));
        }
    }
    Ok(None)
}

/// Those who manage a node: who is told when something is wrong with it.
#[must_use]
pub fn managers(snapshot: &Snapshot, node: Uuid, now: OffsetDateTime) -> Vec<Uuid> {
    snapshot
        .data()
        .accounts
        .iter()
        .filter(|account| {
            let request = Request {
                actor: Actor::Human(**account),
                node: NodeId(node),
                capability: NODE_MANAGE,
                now,
            };
            snapshot
                .evaluate(&request)
                .is_ok_and(|decision| decision.effect == Effect::Allow)
        })
        .map(|AccountId(account)| *account)
        .collect()
}

/// Opens an incident about a node, and tells those who manage the node.
#[allow(clippy::too_many_arguments)]
pub async fn open_incident(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    permit: &Permit,
    node: Uuid,
    title: &str,
    severity: &str,
    by: (Option<Uuid>, &str),
    now: OffsetDateTime,
) -> ApiResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO incident (id, title, status, severity, opened_by, opened_by_name, opened_at, updated_at)
         VALUES ($1, $2, 'open', $3, $4, $5, $6, $6)",
    )
    .bind(id)
    .bind(title)
    .bind(severity)
    .bind(by.0)
    .bind(by.1)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO incident_node (incident_id, node_id) VALUES ($1, $2)")
        .bind(id)
        .bind(node)
        .execute(&mut *conn)
        .await?;
    let seq = events::append(
        conn,
        permit,
        event::INCIDENT_OPENED,
        Some(node),
        json!({ "incident": id, "title": title, "severity": severity, "by": by.1 }),
        now,
    )
    .await?;
    let mut tell = managers(snapshot, node, now);
    tell.retain(|account| Some(*account) != by.0);
    events::notify(conn, &tell, seq).await?;
    Ok(id)
}

/// Says something on an incident.
pub async fn say(
    conn: &mut PgConnection,
    incident: Uuid,
    by: (Option<Uuid>, &str),
    text: &str,
    status: Option<&str>,
    now: OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO incident_update (id, incident_id, at, by_id, by_name, text, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::new_v4())
    .bind(incident)
    .bind(now)
    .bind(by.0)
    .bind(by.1)
    .bind(text)
    .bind(status)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE incident SET updated_at = $2 WHERE id = $1")
        .bind(incident)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// Takes in what a source sent. Returns how many alerts it held and how
/// many of them were matched to a node.
pub async fn take(state: &AppState, source: &PgRow, payload: &Value) -> ApiResult<(usize, usize)> {
    let incoming = parse(payload)
        .map_err(|reason| ApiError::bad_request("invalid_alert", reason.to_owned()))?;
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let permit = Permit::system(Via::System);
    let source_id: Uuid = source.get("id");
    let source_name: String = source.get("name");
    let by = format!("alerts: {source_name}");
    let mut matched = 0;
    for alert in &incoming {
        let mut tx = state.pool.begin().await?;
        let firing = sqlx::query(
            "SELECT id, node_id, incident_id FROM alert WHERE source_id = $1 AND key = $2 AND state = 'firing' FOR UPDATE",
        )
        .bind(source_id)
        .bind(&alert.key)
        .fetch_optional(&mut *tx)
        .await?;
        match (alert.firing, firing) {
            // Still firing: the same alert, told again.
            (true, Some(known)) => {
                sqlx::query("UPDATE alert SET last_at = $2, count = count + 1 WHERE id = $1")
                    .bind(known.get::<Uuid, _>("id"))
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                matched += usize::from(known.get::<Option<Uuid>, _>("node_id").is_some());
            }
            (true, None) => {
                let node = match node_for(&mut tx, &alert.hints).await? {
                    Some(node) => Some(node),
                    None => source.get::<Option<Uuid>, _>("node_id"),
                }
                .filter(|node| snapshot.contains_node(NodeId(*node)));
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO alert (id, source_id, key, title, severity, state, node_id, description, url,
                         labels, first_at, last_at)
                     VALUES ($1, $2, $3, $4, $5, 'firing', $6, $7, $8, $9, $10, $10)",
                )
                .bind(id)
                .bind(source_id)
                .bind(&alert.key)
                .bind(&alert.title)
                .bind(&alert.severity)
                .bind(node)
                .bind(&alert.description)
                .bind(&alert.url)
                .bind(sqlx::types::Json(&alert.labels))
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if let Some(node) = node {
                    matched += 1;
                    events::append(
                        &mut tx,
                        &permit,
                        event::ALERT_FIRED,
                        Some(node),
                        json!({ "alert": id, "title": alert.title, "severity": alert.severity, "source": source_name }),
                        now,
                    )
                    .await?;
                    if source.get::<bool, _>("open_incident") {
                        // One incident about a node at a time: what else
                        // goes wrong there meanwhile is part of it.
                        let open: Option<Uuid> = sqlx::query_scalar(
                            "SELECT i.id FROM incident i JOIN incident_node n ON n.incident_id = i.id
                             WHERE n.node_id = $1 AND i.status <> 'closed' ORDER BY i.seq DESC LIMIT 1 FOR UPDATE OF i",
                        )
                        .bind(node)
                        .fetch_optional(&mut *tx)
                        .await?;
                        let incident = match open {
                            Some(incident) => incident,
                            None => {
                                open_incident(
                                    &mut tx,
                                    &snapshot,
                                    &permit,
                                    node,
                                    &alert.title,
                                    &alert.severity,
                                    (None, &by),
                                    now,
                                )
                                .await?
                            }
                        };
                        sqlx::query("UPDATE alert SET incident_id = $2 WHERE id = $1")
                            .bind(id)
                            .bind(incident)
                            .execute(&mut *tx)
                            .await?;
                        say(
                            &mut tx,
                            incident,
                            (None, &by),
                            &format!("Firing: {}", alert.title),
                            None,
                            now,
                        )
                        .await?;
                    }
                }
            }
            (false, Some(known)) => {
                let id: Uuid = known.get("id");
                sqlx::query("UPDATE alert SET state = 'resolved', resolved_at = $2, last_at = $2 WHERE id = $1")
                    .bind(id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                let node: Option<Uuid> = known.get("node_id");
                matched += usize::from(node.is_some());
                if let Some(node) = node {
                    events::append(
                        &mut tx,
                        &permit,
                        event::ALERT_RESOLVED,
                        Some(node),
                        json!({ "alert": id, "title": alert.title, "source": source_name }),
                        now,
                    )
                    .await?;
                }
                if let Some(incident) = known.get::<Option<Uuid>, _>("incident_id") {
                    let left: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM alert WHERE incident_id = $1 AND state = 'firing'",
                    )
                    .bind(incident)
                    .fetch_one(&mut *tx)
                    .await?;
                    let said = if left == 0 {
                        format!(
                            "Resolved: {}. No alert of this incident is firing any more.",
                            alert.title
                        )
                    } else {
                        format!("Resolved: {}", alert.title)
                    };
                    say(&mut tx, incident, (None, &by), &said, None, now).await?;
                }
            }
            // Resolved, and nothing of it was firing: nothing to say.
            (false, None) => {}
        }
        sqlx::query("UPDATE alert_source SET last_at = $2 WHERE id = $1")
            .bind(source_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok((incoming.len(), matched))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_alert_is_a_title_a_state_and_what_it_is_about() {
        let one = parse(&json!({
            "title": "Disk almost full\nsecond line", "status": "firing", "severity": "critical",
            "node": "shop/web", "url": "https://grafana.example.com/d/1", "description": "92% used",
            "labels": { "instance": "web-1:9100", "team": "shop", "count": 3 },
        }))
        .unwrap();
        assert_eq!(one.len(), 1);
        let alert = &one[0];
        assert_eq!(
            (alert.title.as_str(), alert.key.as_str()),
            ("Disk almost full", "Disk almost full")
        );
        assert!(alert.firing);
        assert_eq!(alert.severity, "critical");
        assert_eq!(alert.url, "https://grafana.example.com/d/1");
        // Only texts are kept as labels.
        assert_eq!(
            alert.labels,
            json!({ "instance": "web-1:9100", "team": "shop" })
                .as_object()
                .unwrap()
                .clone()
        );
        assert_eq!(alert.hints, ["shop/web", "web-1:9100", "web-1"]);

        let resolved = parse(
            &json!({ "key": "disk-web-1", "status": "resolved", "url": "javascript:alert(1)" }),
        )
        .unwrap();
        assert_eq!(
            (resolved[0].title.as_str(), resolved[0].firing),
            ("disk-web-1", false)
        );
        assert_eq!(resolved[0].url, "");
        assert!(resolved[0].hints.is_empty());
        assert!(parse(&json!({ "status": "firing" })).is_err());
        assert!(parse(&json!("nonsense")).is_err());
    }

    #[test]
    fn what_alertmanager_sends_is_one_alert_for_each_of_its_alerts() {
        let message = json!({
            "version": "4", "status": "firing", "receiver": "pilottree",
            "alerts": [
                { "status": "firing", "fingerprint": "a1b2c3",
                  "labels": { "alertname": "HighLatency", "instance": "http://web-1:9100/metrics", "severity": "page",
                              "service": "web" },
                  "annotations": { "summary": "p99 above 2s", "description": "for 10 minutes" },
                  "generatorURL": "http://prometheus.example.com/graph?g0" },
                { "status": "resolved", "labels": { "alertname": "DiskFull", "instance": "db-1:9100" }, "annotations": {} },
                { "status": "firing", "labels": {}, "annotations": {} },
            ],
        });
        let alerts = parse(&message).unwrap();
        // One that says nothing of what it is is left out.
        assert_eq!(alerts.len(), 2);
        assert_eq!(
            (
                alerts[0].key.as_str(),
                alerts[0].title.as_str(),
                alerts[0].severity.as_str(),
                alerts[0].firing
            ),
            ("a1b2c3", "p99 above 2s", "page", true)
        );
        assert_eq!(alerts[0].description, "for 10 minutes");
        assert_eq!(
            alerts[0].hints,
            ["web", "web", "http://web-1:9100/metrics", "web-1"]
        );
        assert_eq!(
            (
                alerts[1].key.as_str(),
                alerts[1].title.as_str(),
                alerts[1].firing
            ),
            ("DiskFull/db-1:9100", "DiskFull", false)
        );
    }

    #[test]
    fn an_instance_is_about_its_host() {
        for (instance, host) in [
            ("web-1:9100", "web-1"),
            ("http://web-1:9100/metrics", "web-1"),
            ("web-1", "web-1"),
            ("shop.example.com", "shop.example.com"),
            ("https://shop.example.com/health", "shop.example.com"),
        ] {
            assert_eq!(host_of(instance), host);
        }
    }
}
