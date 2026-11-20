//! One agent's connection, from the first handshake message to the end.
//!
//! Until the handshake has shown a key the database knows — or a key new
//! to it together with an unused enrolment code — nothing the other side
//! says is acted on. After that, everything it says is about its own
//! machine and is recorded against its own node; no message from an agent
//! changes anything else.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use pilottree_core::builtin::event;
use pilottree_proto::channel::{Channel, Handshake};
use pilottree_proto::inventory::Inventory;
use pilottree_proto::message::{AgentEvent, Down, Hello, Reject, RejectCode, Up, Welcome};
use serde_json::{Value, json};
use sqlx::Row;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::agents::{Live, TunnelEvent, rollout};
use crate::authz::Permit;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{crypto, events, settings};

/// How long the other side has for each step before it is welcomed.
const STEP: Duration = Duration::from_secs(15);
/// How many messages may wait for a slow agent before more are dropped.
const OUTBOX: usize = 32;
/// How much of an agent program travels in one message.
const CHUNK: usize = 192 * 1024;
/// The most that is kept of what an agent says about one event.
const MAX_EVENT_PAYLOAD: usize = 16 * 1024;

/// Why a connection ended, for the log and the event.
#[derive(Debug)]
enum End {
    /// The other side went away or broke the protocol.
    Gone(&'static str),
    /// It said goodbye.
    Bye(String),
    /// Another connection of the same agent took over, or it was revoked.
    Replaced,
    Refused(RejectCode),
    Failed(ApiError),
}

impl From<ApiError> for End {
    fn from(error: ApiError) -> Self {
        End::Failed(error)
    }
}

impl From<sqlx::Error> for End {
    fn from(error: sqlx::Error) -> Self {
        End::Failed(error.into())
    }
}

struct Wire {
    socket: WebSocket,
    channel: Channel,
}

async fn next_frame(socket: &mut WebSocket) -> Result<Vec<u8>, End> {
    loop {
        match socket.recv().await {
            Some(Ok(Message::Binary(frame))) => return Ok(frame.to_vec()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Text(_))) => {
                return Err(End::Gone("text is not part of the protocol"));
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => return Err(End::Gone("closed")),
        }
    }
}

async fn within<T>(step: impl Future<Output = Result<T, End>>) -> Result<T, End> {
    tokio::time::timeout(STEP, step)
        .await
        .map_err(|_| End::Gone("too slow"))?
}

impl Wire {
    async fn send(&mut self, message: &Down) -> Result<(), End> {
        let frames = self
            .channel
            .seal(&message.encode())
            .map_err(|_| End::Gone("could not encrypt"))?;
        for frame in frames {
            self.socket
                .send(Message::Binary(frame.into()))
                .await
                .map_err(|_| End::Gone("closed"))?;
        }
        Ok(())
    }

    /// The next message. May be abandoned and called again.
    async fn receive(&mut self) -> Result<Up, End> {
        loop {
            let frame = next_frame(&mut self.socket).await?;
            let opened = self
                .channel
                .open(&frame)
                .map_err(|_| End::Gone("a frame that does not belong to this channel"))?;
            if let Some(message) = opened {
                return Up::decode(&message).map_err(|_| End::Gone("a message that is not one"));
            }
        }
    }

    async fn refuse(&mut self, code: RejectCode, message: &str) -> End {
        let reject = Down::Reject(Reject {
            code,
            message: message.to_owned(),
        });
        let _ = self.send(&reject).await;
        End::Refused(code)
    }
}

/// The agent a key belongs to.
struct Known {
    id: Uuid,
    node: Uuid,
    name: String,
    acked: u64,
}

/// Serves one WebSocket until it ends.
pub async fn serve(state: AppState, socket: WebSocket, address: Option<String>) {
    match converse(&state, socket, address).await {
        End::Failed(error) => {
            tracing::error!(error = %error.message, "an agent's connection failed")
        }
        end => tracing::debug!(?end, "an agent's connection ended"),
    }
}

async fn handshake(state: &AppState, mut socket: WebSocket) -> Result<(Wire, [u8; 32]), End> {
    let bad = |_| End::Gone("the handshake failed");
    let mut handshake = Handshake::responder(&state.keys.channel.private).map_err(bad)?;
    handshake
        .read(&within(next_frame(&mut socket)).await?)
        .map_err(bad)?;
    let reply = handshake.write().map_err(bad)?;
    socket
        .send(Message::Binary(reply.into()))
        .await
        .map_err(|_| End::Gone("closed"))?;
    handshake
        .read(&within(next_frame(&mut socket)).await?)
        .map_err(bad)?;
    let key = handshake.remote_key().ok_or(End::Gone("no key shown"))?;
    let channel = handshake.finish().map_err(bad)?;
    Ok((Wire { socket, channel }, key))
}

async fn converse(state: &AppState, socket: WebSocket, address: Option<String>) -> End {
    let (mut wire, key) = match handshake(state, socket).await {
        Ok(opened) => opened,
        Err(end) => return end,
    };
    let hello = match within(wire.receive()).await {
        Ok(Up::Hello(hello)) => hello,
        Ok(_) => return wire.refuse(RejectCode::Protocol, "say hello first").await,
        Err(end) => return end,
    };
    if hello.protocol < pilottree_proto::OLDEST_PROTOCOL {
        return wire
            .refuse(
                RejectCode::AgentTooOld,
                "this agent is too old for the server: update the agent",
            )
            .await;
    }
    if hello.protocol > pilottree_proto::PROTOCOL {
        return wire
            .refuse(
                RejectCode::ServerTooOld,
                "this agent is newer than the server: update the server",
            )
            .await;
    }

    let now = state.now();
    let known = match identify(state, &key, &hello, address.as_deref(), now).await {
        Ok(Ok(known)) => known,
        Ok(Err((code, message))) => return wire.refuse(code, message).await,
        Err(error) => return End::Failed(error),
    };
    let settings = match load_settings(state).await {
        Ok(settings) => settings,
        Err(error) => return End::Failed(error),
    };
    let welcome = Down::Welcome(Welcome {
        protocol: pilottree_proto::PROTOCOL,
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
        agent_id: known.id,
        name: known.name.clone(),
        heartbeat_seconds: u32::try_from(settings.agent_heartbeat_seconds).unwrap_or(15),
        inventory_seconds: u32::try_from(settings.agent_inventory_seconds).unwrap_or(60),
        acked_event_seq: known.acked,
        update_key: pilottree_proto::encode_key(&pilottree_proto::update::public_key(
            &state.keys.signing,
        )),
        ticket_key: pilottree_proto::encode_key(&pilottree_proto::update::public_key(
            &state.keys.signing,
        )),
        server_time: Some(now),
    });
    // A new program checking that it can connect: that is all it wanted,
    // and the agent's real connection is left alone.
    if hello.probe {
        return match wire.send(&welcome).await {
            Ok(()) => End::Bye("probe".to_owned()),
            Err(end) => end,
        };
    }

    // Recorded and registered before the agent is told it is welcome, so
    // that whatever it does next finds the server already knowing it is here.
    let connection = Uuid::new_v4();
    let (sender, receiver) = mpsc::channel(OUTBOX);
    if let Err(error) = connected(state, &known, &hello, address.as_deref(), now).await {
        return End::Failed(error);
    }
    state.agents.register(
        known.id,
        Live {
            connection,
            sender,
            connected_at: now,
            last_seen: now,
            load: pilottree_proto::inventory::Load::default(),
            version: hello.version.clone(),
        },
    );
    let silence =
        Duration::from_secs(u64::try_from(settings.agent_heartbeat_seconds).unwrap_or(15) * 3);
    let end = match wire.send(&welcome).await {
        Ok(()) => {
            // What should exist on the machine, first thing: it may have
            // been away while that changed.
            if let Err(error) = crate::discovery::push_watch(state, known.id, true).await {
                tracing::error!(agent = %known.id, error = %error.message, "a machine could not be told which files to watch");
            }
            if hello.limits.browsers.is_some() {
                crate::browser::push(state, known.id).await;
            }
            // A machine that runs modules is told even when there are
            // none: it may hold one that is no longer wanted.
            crate::extensions::push(state, known.id, hello.limits.extensions.is_none()).await;
            if hello.limits.sessions.is_some() {
                crate::sessions::push(state, known.id).await;
                // A delivery it was asked about may have been lost with it.
                if let Err(error) = crate::deliveries::machine_back(state, known.id).await {
                    tracing::error!(error = %error.message, "a machine's deliveries could not be asked for again");
                }
            }
            let address = address.as_deref();
            listen(
                state, &mut wire, &known, connection, receiver, silence, address,
            )
            .await
        }
        Err(end) => end,
    };
    let now_offline = state.agents.unregister(known.id, connection);
    if now_offline {
        state.agents.agent_gone(known.id);
        crate::tools::agent_gone(state, known.id);
    }
    if let Err(error) = disconnected(state, &known, &end, now_offline, address).await {
        tracing::error!(error = %error.message, "an agent's disconnection could not be recorded");
    }
    end
}

async fn load_settings(state: &AppState) -> ApiResult<settings::Settings> {
    let mut conn = state.pool.acquire().await?;
    settings::load(&mut conn).await
}

/// Finds the agent a key belongs to, enrolling it when the key is new and
/// comes with a code that is still good.
async fn identify(
    state: &AppState,
    key: &[u8; 32],
    hello: &Hello,
    address: Option<&str>,
    now: OffsetDateTime,
) -> ApiResult<Result<Known, (RejectCode, &'static str)>> {
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT id, node_id, name, status, acked_event_seq FROM agent WHERE public_key = $1",
    )
    .bind(key.as_slice())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = row {
        return Ok(match row.get::<String, _>("status").as_str() {
            "active" => Ok(Known {
                id: row.get("id"),
                node: row.get("node_id"),
                name: row.get("name"),
                acked: u64::try_from(row.get::<i64, _>("acked_event_seq")).unwrap_or(0),
            }),
            _ => Err((RejectCode::Revoked, "this agent has been revoked")),
        });
    }
    let Some(secret) = hello.enroll.as_deref() else {
        return Ok(Err((
            RejectCode::UnknownAgent,
            "the server does not know this agent: enrol it with a new code",
        )));
    };
    let invalid = (
        RejectCode::InvalidCode,
        "the enrolment code is wrong, used or expired",
    );
    let enrollment = sqlx::query(
        "SELECT e.id, e.agent_id FROM agent_enrollment e
         WHERE e.secret_hash = $1 AND e.used_at IS NULL AND e.expires_at > $2 FOR UPDATE",
    )
    .bind(crypto::sha256(secret.as_bytes()))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(enrollment) = enrollment else {
        return Ok(Err(invalid));
    };
    let agent: Uuid = enrollment.get("agent_id");
    // A new key is a new agent on that node: its own events start over.
    let row = sqlx::query(
        "UPDATE agent SET public_key = $2, status = 'active', enrolled_at = $3, revoked_at = NULL,
             acked_event_seq = 0, update_state = 'idle', update_version = NULL, update_detail = NULL
         WHERE id = $1 RETURNING node_id, name",
    )
    .bind(agent)
    .bind(key.as_slice())
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE agent_enrollment SET used_at = $2 WHERE id = $1")
        .bind(enrollment.get::<Uuid, _>("id"))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let known = Known {
        id: agent,
        node: row.get("node_id"),
        name: row.get("name"),
        acked: 0,
    };
    let permit = Permit::agent(agent, address.map(str::to_owned));
    let payload = json!({ "agent": agent, "name": known.name, "version": hello.version, "hostname": hello.host.hostname });
    events::append(
        &mut tx,
        &permit,
        event::AGENT_ENROLLED,
        Some(known.node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(known))
}

/// Records what the agent said about itself as it connected.
async fn connected(
    state: &AppState,
    known: &Known,
    hello: &Hello,
    address: Option<&str>,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let mut host = hello.host.clone();
    bound_host(&mut host);
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE agent SET version = $2, protocol = $3, target = $4, host = $5, limits = $6,
             last_connected_at = $7, last_seen_at = $7, last_address = $8, offline_notified_at = NULL
         WHERE id = $1",
    )
    .bind(known.id)
    .bind(clip(&hello.version, 64))
    .bind(i32::try_from(hello.protocol).unwrap_or(i32::MAX))
    .bind(clip(&hello.target, 64))
    .bind(sqlx::types::Json(&host))
    .bind(sqlx::types::Json(&hello.limits))
    .bind(now)
    .bind(address)
    .execute(&mut *tx)
    .await?;
    let permit = Permit::agent(known.id, address.map(str::to_owned));
    let payload = json!({ "agent": known.id, "version": clip(&hello.version, 64) });
    events::append(
        &mut tx,
        &permit,
        event::AGENT_CONNECTED,
        Some(known.node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn disconnected(
    state: &AppState,
    known: &Known,
    end: &End,
    now_offline: bool,
    address: Option<String>,
) -> ApiResult<()> {
    let now = state.now();
    let (reason, detail) = match end {
        End::Bye(reason) => (clip(reason, 64), None),
        End::Gone(why) => ("lost".to_owned(), Some((*why).to_owned())),
        End::Replaced => ("replaced".to_owned(), None),
        End::Refused(code) => ("refused".to_owned(), Some(format!("{code:?}"))),
        End::Failed(_) => ("error".to_owned(), None),
    };
    let mut tx = state.pool.begin().await?;
    if now_offline {
        sqlx::query("UPDATE agent SET last_disconnected_at = $2, last_seen_at = $2 WHERE id = $1")
            .bind(known.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    let permit = Permit::agent(known.id, address);
    let payload = json!({ "agent": known.id, "reason": reason, "detail": detail });
    events::append(
        &mut tx,
        &permit,
        event::AGENT_DISCONNECTED,
        Some(known.node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn bound_host(host: &mut pilottree_proto::inventory::Host) {
    for text in [
        &mut host.hostname,
        &mut host.os_name,
        &mut host.os_version,
        &mut host.kernel,
        &mut host.arch,
        &mut host.boot_id,
    ] {
        *text = clip(text, 256);
    }
}

#[allow(clippy::too_many_arguments)]
async fn listen(
    state: &AppState,
    wire: &mut Wire,
    known: &Known,
    connection: Uuid,
    mut outbox: mpsc::Receiver<Down>,
    silence: Duration,
    address: Option<&str>,
) -> End {
    let mut acked = known.acked;
    let mut last_written = state.now();
    loop {
        let incoming = tokio::select! {
            incoming = tokio::time::timeout(silence, wire.receive()) => match incoming {
                Ok(Ok(message)) => message,
                Ok(Err(end)) => return end,
                Err(_) => return End::Gone("silent"),
            },
            outgoing = outbox.recv() => match outgoing {
                Some(message) => match wire.send(&message).await {
                    Ok(()) => continue,
                    Err(end) => return end,
                },
                // The hub let go of this connection.
                None => return End::Replaced,
            },
        };
        let now = state.now();
        let handled: Result<Option<Down>, End> = match incoming {
            Up::Heartbeat(heartbeat) => {
                state.agents.beat(known.id, connection, heartbeat.load, now);
                // Not on every beat: the console reads the live state; the
                // database only needs to be roughly right after a restart.
                if now - last_written > time::Duration::seconds(60) {
                    last_written = now;
                    sqlx::query("UPDATE agent SET last_seen_at = $2 WHERE id = $1")
                        .bind(known.id)
                        .bind(now)
                        .execute(&state.pool)
                        .await
                        .map(|_| Some(Down::Ack { seq: acked }))
                        .map_err(End::from)
                } else {
                    Ok(Some(Down::Ack { seq: acked }))
                }
            }
            Up::Inventory(inventory) => store_inventory(state, known, *inventory, now)
                .await
                .map(|()| None)
                .map_err(End::from),
            Up::Event(reported) => match record(state, known, &reported, acked, address, now).await
            {
                Ok(seq) => {
                    acked = seq;
                    Ok(Some(Down::Ack { seq: acked }))
                }
                Err(error) => Err(End::from(error)),
            },
            Up::FetchUpdate {
                version,
                target,
                offset,
            } => Ok(Some(piece(state, &version, &target, offset))),
            Up::SessionReport { sessions } => {
                crate::sessions::reported(state, known.id, address, sessions, now)
                    .await
                    .map(|()| None)
                    .map_err(End::from)
            }
            Up::SessionPurged { id, error } => {
                crate::sessions::purged(state, known.id, address, id, &error, now)
                    .await
                    .map(|()| None)
                    .map_err(End::from)
            }
            Up::TermOutput { term, data } => {
                let passed = data_encoding::BASE64
                    .decode(data.as_bytes())
                    .is_ok_and(|bytes| state.agents.term_output(known.id, term, bytes));
                // Not this agent's terminal, or one nobody has open any
                // more: it need not go on.
                Ok((!passed).then_some(Down::TermClose { term }))
            }
            Up::TermClosed { term, reason } => {
                state.agents.term_closed(known.id, term, clip(&reason, 200));
                Ok(None)
            }
            Up::SecretRevealed {
                request,
                value,
                error,
            } => {
                let result = value.ok_or_else(|| clip(&error, 500));
                state.agents.revealed(known.id, request, result);
                Ok(None)
            }
            Up::Bye { reason } => return End::Bye(reason),
            Up::OpStarted { id } => crate::operations::started(state, known.id, id)
                .await
                .map(|()| None)
                .map_err(End::from),
            // Kept, then acknowledged: the machine sends it again until it is.
            Up::OpResult { id, result } => {
                crate::operations::finished(state, known.id, id, *result)
                    .await
                    .map(|()| Some(Down::OpAck { id }))
                    .map_err(End::from)
            }
            Up::LocalHalt { halted, reason } => crate::operations::machine_halt(
                state,
                known.id,
                known.node,
                halted,
                &clip(&reason, 500),
            )
            .await
            .map(|()| None)
            .map_err(End::from),
            // Answered when it can be: an approval may be a long wait, and
            // this connection has other things to carry meanwhile.
            Up::ToolCall {
                call,
                session,
                method,
                params,
            } => {
                crate::tools::take(state, known.id, call, session, clip(&method, 64), params);
                Ok(None)
            }
            Up::ToolCancel { call } => crate::tools::cancel(state, known.id, call)
                .await
                .map(|()| None)
                .map_err(End::from),
            // Kept, then said to be: the machine sends each again until it is.
            Up::Turn { record } => {
                let key = pilottree_proto::message::turn_key(record.id);
                crate::timeline::recorded(state, known.id, *record)
                    .await
                    .map(|()| Some(Down::Kept { key }))
                    .map_err(End::from)
            }
            Up::TurnReverted { reverted } => {
                let key = pilottree_proto::message::revert_key(reverted.request);
                crate::timeline::reverted(state, known.id, reverted)
                    .await
                    .map(|()| Some(Down::Kept { key }))
                    .map_err(End::from)
            }
            Up::Delivered { delivered } => {
                let key = pilottree_proto::message::delivery_key(delivered.delivery, delivered.run);
                crate::deliveries::delivered(state, known.id, *delivered)
                    .await
                    .map(|()| Some(Down::Kept { key }))
                    .map_err(End::from)
            }
            Up::BranchPushed {
                request,
                session: _,
                head,
                dirty,
                error,
            } => {
                let key = pilottree_proto::message::push_key(request);
                crate::handover::pushed(state, known.id, request, &head, dirty, &error)
                    .await
                    .map(|()| Some(Down::Kept { key }))
                    .map_err(End::from)
            }
            Up::Told { request, error, .. } => {
                let result = if error.is_empty() {
                    Ok(String::new())
                } else {
                    Err(clip(&error, 500))
                };
                state.agents.revealed(known.id, request, result);
                Ok(None)
            }
            Up::FetchExtension {
                id,
                version,
                offset,
            } => Ok(Some(
                crate::extensions::piece(state, known.id, &id, &version, offset).await,
            )),
            Up::Extensions { extensions } => {
                crate::extensions::reported(state, known.id, extensions, now)
                    .await
                    .map(|()| None)
                    .map_err(End::from)
            }
            Up::Browsers { browsers } => crate::browser::reported(state, known.id, browsers)
                .await
                .map(|()| None)
                .map_err(End::from),
            Up::BrowserPurged { browser, error } => {
                crate::browser::purged(state, known.id, browser, &error)
                    .await
                    .map(|()| None)
                    .map_err(End::from)
            }
            Up::TunnelData { tunnel, data } => {
                let passed = data_encoding::BASE64
                    .decode(data.as_bytes())
                    .is_ok_and(|bytes| {
                        state
                            .agents
                            .tunnel_event(known.id, tunnel, TunnelEvent::Data(bytes))
                    });
                // Nobody is at the other end of it any more.
                Ok((!passed).then_some(Down::TunnelClose { tunnel }))
            }
            Up::TunnelAck { tunnel, bytes } => {
                state
                    .agents
                    .tunnel_event(known.id, tunnel, TunnelEvent::Written(bytes));
                Ok(None)
            }
            Up::TunnelClosed { tunnel, reason } => {
                state.agents.tunnel_event(
                    known.id,
                    tunnel,
                    TunnelEvent::Closed(clip(&reason, 300)),
                );
                Ok(None)
            }
            Up::Pong { .. } | Up::Hello(_) | Up::Unknown => Ok(None),
        };
        match handled {
            Ok(Some(answer)) => {
                if let Err(end) = wire.send(&answer).await {
                    return end;
                }
            }
            Ok(None) => {}
            Err(end) => return end,
        }
    }
}

async fn store_inventory(
    state: &AppState,
    known: &Known,
    mut inventory: Inventory,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let truncated = inventory.bound();
    bound_host(&mut inventory.host);
    sqlx::query(
        "INSERT INTO agent_inventory (agent_id, reported_at, received_at, truncated, data) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (agent_id) DO UPDATE SET reported_at = EXCLUDED.reported_at,
             received_at = EXCLUDED.received_at, truncated = EXCLUDED.truncated, data = EXCLUDED.data",
    )
    .bind(known.id)
    .bind(inventory.at)
    .bind(now)
    .bind(truncated)
    .bind(sqlx::types::Json(&inventory))
    .execute(&state.pool)
    .await?;
    // What the report holds that a map is made of. A report is kept even
    // when this cannot be worked out just now.
    if let Err(error) = crate::discovery::observed(state, known.id, &inventory, now).await {
        tracing::error!(agent = %known.id, error = %error.message, "a machine's report could not be read for the map");
    }
    Ok(())
}

/// The kind of event an agent's report becomes. One it does not know is
/// acknowledged and dropped: a newer agent must not be stuck resending it.
fn event_type(kind: &str) -> Option<&'static str> {
    match kind {
        "started" => Some(event::AGENT_STARTED),
        "connection_lost" => Some(event::AGENT_CONNECTION_LOST),
        "update_applied" => Some(event::AGENT_UPDATE_APPLIED),
        "update_failed" => Some(event::AGENT_UPDATE_FAILED),
        "update_refused" => Some(event::AGENT_UPDATE_REFUSED),
        _ => None,
    }
}

/// Keeps one of the agent's own events. Returns the number acknowledged.
async fn record(
    state: &AppState,
    known: &Known,
    reported: &AgentEvent,
    acked: u64,
    address: Option<&str>,
    now: OffsetDateTime,
) -> ApiResult<u64> {
    // Seen already: the acknowledgement was lost, not the event.
    if reported.seq <= acked {
        return Ok(acked);
    }
    let mut tx = state.pool.begin().await?;
    if let Some(kind) = event_type(&reported.kind) {
        let details = if reported.payload.to_string().len() > MAX_EVENT_PAYLOAD {
            json!({ "truncated": true })
        } else {
            reported.payload.clone()
        };
        // The time is the agent's own claim; the event's is the server's.
        let payload = json!({
            "agent": known.id,
            "reported_at": reported.at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "details": details,
        });
        let permit = Permit::agent(known.id, address.map(str::to_owned));
        events::append(&mut tx, &permit, kind, Some(known.node), payload, now).await?;
        if matches!(
            kind,
            event::AGENT_UPDATE_FAILED | event::AGENT_UPDATE_REFUSED
        ) {
            let reason = reported
                .payload
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("no reason given");
            rollout::failed(&mut tx, known.id, &clip(reason, 300), now).await?;
        }
    } else {
        tracing::warn!(kind = %clip(&reported.kind, 64), "an agent reported a kind of event this server does not know");
    }
    sqlx::query("UPDATE agent SET acked_event_seq = $2 WHERE id = $1")
        .bind(known.id)
        .bind(i64::try_from(reported.seq).unwrap_or(i64::MAX))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(reported.seq)
}

/// A piece of the program an agent is fetching.
fn piece(state: &AppState, version: &str, target: &str, offset: u64) -> Down {
    let program = state
        .programs
        .get(target)
        .filter(|program| program.manifest.version == version);
    let Some(program) = program else {
        return Down::UpdateUnavailable {
            version: version.to_owned(),
        };
    };
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(program.bytes.len());
    let end = (start + CHUNK).min(program.bytes.len());
    Down::UpdateChunk {
        version: version.to_owned(),
        offset,
        data: data_encoding::BASE64.encode(&program.bytes[start..end]),
        last: end == program.bytes.len(),
    }
}
