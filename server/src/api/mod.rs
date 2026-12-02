//! The API: every route, with the policy that says who may call it.

pub mod admin;
pub mod agents;
pub mod audit;
pub mod auth;
pub mod automation;
pub mod backups;
pub mod batches;
pub mod browser;
pub mod deliveries;
pub mod deploys;
pub mod discovery;
pub mod extensions;
pub mod grants;
pub mod handover;
pub mod home;
pub mod incidents;
pub mod me;
pub mod memory;
pub mod operations;
pub mod ops;
pub mod packs;
pub mod passkeys;
pub mod reports;
pub mod secrets;
pub mod sessions;
pub mod setup;
pub mod timeline;
pub mod tree;
pub mod update;
pub mod work;

use crate::authz::Stage;
use crate::http::Api;
use crate::http::Policy::{AnyStage, At, Platform, Public, SignedIn};

/// Marks a route that needs identity confirmed in the last few minutes.
const REAUTH: bool = true;
const NO: bool = false;

#[must_use]
#[rustfmt::skip]
pub fn api() -> Api {
    Api::default()
        // Operations
        .route("GET",    "/healthz",                                Public,   NO, "The process is running", ops::healthz)
        .route("GET",    "/readyz",                                 Public,   NO, "The database answers", ops::readyz)
        .route("GET",    "/metrics",                                Public,   NO, "Prometheus metrics", ops::metrics)
        .route("GET",    "/api/v1/version",                         Public,   NO, "Name and version", ops::version)
        .route("GET",    "/api/v1/openapi.json",                    Public,   NO, "This listing", ops::openapi)
        // First start
        .route("GET",    "/api/v1/setup/status",                    Public,   NO, "Whether PilotTree has been set up", setup::status)
        .route("POST",   "/api/v1/setup/admin",                     Public,   NO, "Create an administrator with a setup code", setup::create_admin)
        // Signing in
        .route("GET",    "/api/v1/auth/state",                      Public,   NO, "Where the caller is in signing in", auth::state)
        .route("POST",   "/api/v1/auth/login",                      Public,   NO, "First step: username and password", auth::login)
        .route("POST",   "/api/v1/auth/login/totp",                 At(Stage::SecondFactor), NO, "Second step: a code from the authenticator app", auth::login_totp)
        .route("POST",   "/api/v1/auth/login/recovery",             At(Stage::SecondFactor), NO, "Second step: a recovery code", auth::login_recovery)
        .route("POST",   "/api/v1/auth/passkey/challenge",          AnyStage, NO, "A challenge for the account's passkeys", passkeys::challenge)
        .route("POST",   "/api/v1/auth/login/passkey",              At(Stage::SecondFactor), NO, "Second step: a passkey", auth::login_passkey)
        .route("POST",   "/api/v1/auth/reauth",                     SignedIn, NO, "Confirm identity for sensitive actions", auth::reauth)
        .route("POST",   "/api/v1/auth/reauth/passkey",             SignedIn, NO, "Confirm identity with a passkey", auth::reauth_passkey)
        .route("POST",   "/api/v1/auth/logout",                     AnyStage, NO, "Sign out", auth::logout)
        .route("GET",    "/api/v1/invites/{token}",                 Public,   NO, "What an invitation link is for", admin::invite_info)
        .route("POST",   "/api/v1/invites/accept",                  Public,   NO, "Use an invitation", admin::accept_invite)
        // One's own account
        .route("GET",    "/api/v1/me",                              SignedIn, NO, "One's own account", me::get)
        .route("PATCH",  "/api/v1/me",                              SignedIn, NO, "Change one's profile", me::patch)
        .route("POST",   "/api/v1/me/password",                     SignedIn, NO, "Change one's password", me::change_password)
        .route("POST",   "/api/v1/me/totp/begin",                   AnyStage, NO, "Start setting up the authenticator app", me::totp_begin)
        .route("POST",   "/api/v1/me/totp/confirm",                 AnyStage, NO, "Confirm the authenticator app with a code", me::totp_confirm)
        .route("DELETE", "/api/v1/me/totp",                         SignedIn, REAUTH, "Remove the authenticator app (a passkey must remain)", passkeys::remove_totp)
        .route("GET",    "/api/v1/me/passkeys",                     SignedIn, NO, "One's passkeys", passkeys::list)
        .route("POST",   "/api/v1/me/passkeys/begin",               AnyStage, NO, "Start adding a passkey", passkeys::register_begin)
        .route("POST",   "/api/v1/me/passkeys/finish",              AnyStage, NO, "Finish adding a passkey", passkeys::register_finish)
        .route("DELETE", "/api/v1/me/passkeys/{id}",                SignedIn, REAUTH, "Remove a passkey (another second factor must remain)", passkeys::remove)
        .route("POST",   "/api/v1/me/recovery-codes",               SignedIn, REAUTH, "Replace one's recovery codes", me::regenerate_recovery_codes)
        .route("GET",    "/api/v1/me/sessions",                     SignedIn, NO, "Where one is signed in", me::sessions)
        .route("DELETE", "/api/v1/me/sessions/{id}",                SignedIn, NO, "Sign one of one's devices out", me::revoke_session)
        .route("GET",    "/api/v1/me/tokens",                       SignedIn, NO, "One's API tokens", me::tokens)
        .route("POST",   "/api/v1/me/tokens",                       SignedIn, REAUTH, "Create an API token", me::create_token)
        .route("DELETE", "/api/v1/me/tokens/{id}",                  SignedIn, NO, "Revoke an API token", me::revoke_token)
        .route("GET",    "/api/v1/me/notifications",                SignedIn, NO, "One's notifications", me::notifications)
        .route("POST",   "/api/v1/me/notifications/read",           SignedIn, NO, "Mark one's notifications read", me::read_notifications)
        // Platform administration
        .route("GET",    "/api/v1/admin/accounts",                  Platform, NO, "All accounts", admin::accounts)
        .route("POST",   "/api/v1/admin/accounts/{id}/disable",     Platform, REAUTH, "Disable an account and end its sessions", admin::disable)
        .route("POST",   "/api/v1/admin/accounts/{id}/enable",      Platform, REAUTH, "Enable a disabled account", admin::enable)
        .route("DELETE", "/api/v1/admin/accounts/{id}",             Platform, REAUTH, "Delete an account", admin::delete)
        .route("POST",   "/api/v1/admin/accounts/{id}/reset-credentials", Platform, REAUTH, "Reset an account's password and second factor", admin::reset_credentials)
        .route("GET",    "/api/v1/admin/accounts/{id}/sessions",    Platform, NO, "Where an account is signed in", admin::account_sessions)
        .route("DELETE", "/api/v1/admin/accounts/{id}/sessions",    Platform, NO, "Sign an account out everywhere", admin::revoke_account_sessions)
        .route("DELETE", "/api/v1/admin/sessions/{id}",             Platform, NO, "Sign one device out", admin::revoke_session)
        .route("GET",    "/api/v1/admin/invites",                   Platform, NO, "Invitations not used yet", admin::invites)
        .route("POST",   "/api/v1/admin/invites",                   Platform, REAUTH, "Invite someone", admin::create_invite)
        .route("DELETE", "/api/v1/admin/invites/{id}",              Platform, NO, "Withdraw an invitation", admin::revoke_invite)
        .route("POST",   "/api/v1/admin/platform-admins",           Platform, REAUTH, "Make an account a platform administrator", admin::add_platform_admin)
        .route("DELETE", "/api/v1/admin/platform-admins/{id}",      Platform, REAUTH, "Remove a platform administrator", admin::remove_platform_admin)
        .route("GET",    "/api/v1/admin/services",                  Platform, NO, "The service identities: accounts no person is behind", automation::services)
        .route("POST",   "/api/v1/admin/services",                  Platform, REAUTH, "Make a service identity", automation::create_service)
        .route("POST",   "/api/v1/admin/services/{id}/tokens",      Platform, REAUTH, "Make an API token of a service identity; shown once", automation::service_token)
        .route("GET",    "/api/v1/admin/settings",                  Platform, NO, "The platform's settings", admin::get_settings)
        .route("PATCH",  "/api/v1/admin/settings",                  Platform, REAUTH, "Change the platform's settings", admin::patch_settings)
        .route("GET",    "/api/v1/admin/events",                    Platform, NO, "Events that are not about a node", admin::platform_events)
        .route("GET",    "/api/v1/admin/events/verify",             Platform, NO, "Check the event log's hash chain", admin::verify_events)
        .route("GET",    "/api/v1/admin/health",                    Platform, NO, "The state of the server", admin::health)
        .route("GET",    "/api/v1/admin/update",                    Platform, NO, "The release this server runs, and the newest its host found when last asked", update::get)
        .route("POST",   "/api/v1/admin/update/check",              Platform, NO, "Ask the server's host which release is the newest", update::check)
        .route("POST",   "/api/v1/admin/update",                    Platform, REAUTH, "Ask the server's host to install the newest release", update::start)
        .route("GET",    "/api/v1/admin/backups",                   Platform, NO, "The backups, and whether one can be made", backups::list)
        .route("POST",   "/api/v1/admin/backups",                   Platform, REAUTH, "Make a backup now", backups::create)
        .route("DELETE", "/api/v1/admin/backups/{name}",            Platform, REAUTH, "Delete a backup", backups::remove)
        // The tree
        .route("GET",    "/api/v1/tree",                            SignedIn, NO, "The nodes and edges the caller may see", tree::tree)
        .route("POST",   "/api/v1/nodes",                           SignedIn, NO, "Create a node (node.manage on the parent)", tree::create_node)
        .route("GET",    "/api/v1/nodes/{id}",                      SignedIn, NO, "One node (view)", tree::get_node)
        .route("PATCH",  "/api/v1/nodes/{id}",                      SignedIn, NO, "Change a node (node.manage)", tree::patch_node)
        .route("POST",   "/api/v1/nodes/{id}/move",                 SignedIn, REAUTH, "Move a node (node.manage and grant.manage at both ends)", tree::move_node)
        .route("DELETE", "/api/v1/nodes/{id}",                      SignedIn, NO, "Delete a node without children (node.manage)", tree::delete_node)
        .route("POST",   "/api/v1/edges",                           SignedIn, NO, "Connect two nodes (node.manage on both)", tree::create_edge)
        .route("DELETE", "/api/v1/edges/{id}",                      SignedIn, NO, "Remove an edge (node.manage on both ends)", tree::delete_edge)
        .route("GET",    "/api/v1/environments",                    SignedIn, NO, "The environments", tree::environments)
        .route("PUT",    "/api/v1/environments/{key}",              SignedIn, NO, "Create or change an environment (node.manage on the root)", tree::put_environment)
        .route("DELETE", "/api/v1/environments/{key}",              SignedIn, NO, "Delete an environment (node.manage on the root)", tree::delete_environment)
        .route("GET",    "/api/v1/registry",                        SignedIn, NO, "The kinds of node, edge, capability and event", tree::registry)
        // Grants, AI policy, roles
        .route("GET",    "/api/v1/nodes/{id}/grants",               SignedIn, NO, "Grants on a node and inherited (grant.manage)", grants::node_grants)
        .route("POST",   "/api/v1/nodes/{id}/grants",               SignedIn, REAUTH, "Create a grant", grants::create_grant)
        .route("DELETE", "/api/v1/grants/{id}",                     SignedIn, REAUTH, "Revoke a grant", grants::revoke_grant)
        .route("PUT",    "/api/v1/nodes/{id}/ai-policy",            SignedIn, REAUTH, "Set what an AI may do on a node", grants::put_ai_policy)
        .route("GET",    "/api/v1/nodes/{id}/effective",            SignedIn, NO, "Everyone's effective permissions on a node (grant.manage)", grants::effective)
        .route("GET",    "/api/v1/authz/simulate",                  SignedIn, NO, "What an account or its AI may do on a node, and why", grants::simulate)
        .route("GET",    "/api/v1/subjects",                        SignedIn, NO, "Accounts and project roles", grants::subjects)
        .route("GET",    "/api/v1/roles",                           SignedIn, NO, "Project roles and their members", grants::roles)
        .route("POST",   "/api/v1/roles",                           SignedIn, REAUTH, "Create a project role (project owner)", grants::create_role)
        .route("DELETE", "/api/v1/roles/{id}",                      SignedIn, REAUTH, "Delete a project role (project owner)", grants::delete_role)
        .route("POST",   "/api/v1/roles/{id}/members",              SignedIn, REAUTH, "Add someone to a project role (project owner)", grants::add_role_member)
        .route("DELETE", "/api/v1/roles/{id}/members/{account}",    SignedIn, REAUTH, "Remove someone from a project role (project owner)", grants::remove_role_member)
        // Agents
        .route("GET",    "/agent/v1",                               Public,   NO, "Where an agent connects (a WebSocket; the agent's key is checked inside)", agents::connect)
        .route("GET",    "/agent/v1/programs",                      Public,   NO, "The agent programs this server hands out", agents::programs)
        .route("GET",    "/agent/v1/programs/{target}",             Public,   NO, "Download the agent program for a kind of machine", agents::download)
        .route("GET",    "/api/v1/agents",                          SignedIn, NO, "The agents on nodes the caller may see", agents::list)
        .route("GET",    "/api/v1/nodes/{id}/agent",                SignedIn, NO, "A node's agent and what it last reported (view)", agents::of_node)
        .route("POST",   "/api/v1/nodes/{id}/agent",                SignedIn, REAUTH, "Prepare a place for an agent and issue an enrolment code (node.manage)", agents::enroll)
        .route("DELETE", "/api/v1/agents/{id}",                     SignedIn, REAUTH, "Revoke an agent (node.manage)", agents::revoke)
        .route("POST",   "/api/v1/agents/{id}/refresh",             SignedIn, NO, "Ask an agent for its inventory now (view)", agents::refresh)
        .route("GET",    "/api/v1/admin/agents",                    Platform, NO, "Every agent, and the programs the server can offer", agents::admin_list)
        .route("POST",   "/api/v1/admin/agents/update",             Platform, REAUTH, "Start bringing agents to the newest version", agents::start_rollout)
        .route("POST",   "/api/v1/admin/agents/update/cancel",      Platform, NO, "Take back updates not offered yet", agents::cancel_rollout)
        // Sessions
        .route("GET",    "/api/v1/me/home",                         SignedIn, NO, "What is waiting for the caller: their sessions, work items and what went wrong", home::home)
        .route("GET",    "/api/v1/sessions",                        SignedIn, NO, "The caller's sessions and those on nodes they may see", sessions::list)
        .route("GET",    "/api/v1/sessions/options",                SignedIn, NO, "What a new session about a node could be: machines, runtimes, what it would be given", sessions::options)
        .route("POST",   "/api/v1/sessions",                        SignedIn, NO, "Start a session (session.manage on the node and on the machine)", sessions::create)
        .route("GET",    "/api/v1/sessions/{id}",                   SignedIn, NO, "One session", sessions::get)
        .route("PATCH",  "/api/v1/sessions/{id}",                   SignedIn, NO, "Rename a session, or open or close it to watching (its owner)", sessions::patch)
        .route("POST",   "/api/v1/sessions/{id}/start",             SignedIn, NO, "Run a stopped session again (its owner)", sessions::start)
        .route("POST",   "/api/v1/sessions/{id}/stop",              SignedIn, NO, "Stop a session; its files and conversation stay (its owner, or grant.manage on its node)", sessions::stop)
        .route("POST",   "/api/v1/sessions/{id}/archive",           SignedIn, NO, "Stop a session for good; its files stay on the machine (its owner, or grant.manage)", sessions::archive)
        .route("DELETE", "/api/v1/sessions/{id}",                   SignedIn, NO, "Remove an archived session's files from its machine; its branch stays", sessions::purge)
        .route("GET",    "/api/v1/sessions/{id}/terminal",          SignedIn, NO, "A terminal on a session (a WebSocket; mode=watch only looks)", sessions::terminal)
        .route("GET",    "/api/v1/nodes/{id}/session-setup",        SignedIn, NO, "What sessions on a node are given to work with (view)", sessions::get_setup)
        .route("PUT",    "/api/v1/nodes/{id}/session-setup",        SignedIn, REAUTH, "Say what sessions on a node and below are given (node.manage)", sessions::put_setup)
        .route("DELETE", "/api/v1/nodes/{id}/session-setup",        SignedIn, REAUTH, "Remove a node's session setup (node.manage)", sessions::delete_setup)
        // Secrets
        .route("GET",    "/api/v1/nodes/{id}/secrets",              SignedIn, NO, "Where the secrets of a node and above are kept — never their values", secrets::list)
        .route("POST",   "/api/v1/nodes/{id}/secrets",              SignedIn, REAUTH, "Say where a secret is kept (secret.manage)", secrets::create)
        .route("DELETE", "/api/v1/secrets/{id}",                    SignedIn, REAUTH, "Forget where a secret is kept (secret.manage)", secrets::remove)
        .route("POST",   "/api/v1/secrets/{id}/reveal",             SignedIn, REAUTH, "Have a machine read a secret and show its value (secret.view)", secrets::reveal)
        // Operations, approvals, rules about commands, the emergency stop
        .route("GET",    "/api/v1/nodes/{id}/operating",            SignedIn, NO, "What can be done on a node: the machine behind it, what it allows, what the caller may ask for (view)", operations::operating)
        .route("POST",   "/api/v1/nodes/{id}/operations",           SignedIn, NO, "Ask for something to be done on the machine behind a node (read, write, exec or service.control)", operations::ask)
        .route("GET",    "/api/v1/operations",                      SignedIn, NO, "Operations on a node and below, of a session, or one's own", operations::list)
        .route("GET",    "/api/v1/operations/{id}",                 SignedIn, NO, "One operation, and what it printed (its asker, or audit.read)", operations::get)
        .route("POST",   "/api/v1/operations/{id}/approve",         SignedIn, NO, "Approve an operation that waits (approval.decide; never one's own request)", operations::approve)
        .route("POST",   "/api/v1/operations/{id}/deny",            SignedIn, NO, "Deny an operation that waits (approval.decide)", operations::deny)
        .route("POST",   "/api/v1/operations/{id}/cancel",          SignedIn, NO, "Withdraw an operation (its asker, or approval.decide)", operations::cancel)
        .route("POST",   "/api/v1/batches",                         SignedIn, NO, "Do the same thing to several nodes: the first now, the rest once the caller says to go on", batches::begin)
        .route("GET",    "/api/v1/batches",                         SignedIn, NO, "The caller's batches", batches::list)
        .route("GET",    "/api/v1/batches/{id}",                    SignedIn, NO, "One batch: each node's turn and the operation it came to (whoever started it)", batches::get)
        .route("POST",   "/api/v1/batches/{id}/confirm",            SignedIn, NO, "Go on with the rest of a batch after its first node (whoever started it)", batches::confirm)
        .route("POST",   "/api/v1/batches/{id}/cancel",             SignedIn, NO, "Stop a batch where it is (whoever started it)", batches::cancel)
        .route("GET",    "/api/v1/nodes/{id}/automations",          SignedIn, NO, "The tasks that run by themselves on a node, and how their runs went (view)", automation::list)
        .route("POST",   "/api/v1/nodes/{id}/automations",          SignedIn, REAUTH, "Define a task that runs by itself on a node (grant.manage)", automation::create)
        .route("PUT",    "/api/v1/automations/{id}",                SignedIn, REAUTH, "Change a task that runs by itself (grant.manage)", automation::update)
        .route("DELETE", "/api/v1/automations/{id}",                SignedIn, REAUTH, "Remove a task that runs by itself (grant.manage)", automation::remove)
        .route("POST",   "/api/v1/automations/{id}/run",            SignedIn, NO, "Start a run of a task now (grant.manage)", automation::run)
        .route("GET",    "/api/v1/approvals",                       SignedIn, NO, "What waits for the caller's decision, and what of the caller's waits for someone's", operations::approvals)
        .route("DELETE", "/api/v1/approvals/standing/{id}",         SignedIn, NO, "End an approval given for the rest of a session (its giver, or the session's owner)", operations::end_standing)
        .route("GET",    "/api/v1/nodes/{id}/command-rules",        SignedIn, NO, "The rules about commands on a node and those it inherits (view)", operations::rules)
        .route("POST",   "/api/v1/nodes/{id}/command-rules",        SignedIn, REAUTH, "Add a rule about commands (grant.manage)", operations::create_rule)
        .route("DELETE", "/api/v1/command-rules/{id}",              SignedIn, REAUTH, "Remove a rule about commands (grant.manage)", operations::delete_rule)
        .route("GET",    "/api/v1/halts",                           SignedIn, NO, "The emergency stops in force, and the machines stopped from the machine itself", operations::halts)
        .route("POST",   "/api/v1/nodes/{id}/halt",                 SignedIn, NO, "Stop every AI on a node and below, now (anyone who sees the node)", operations::set_halt)
        .route("DELETE", "/api/v1/nodes/{id}/halt",                 SignedIn, REAUTH, "Lift the emergency stop on a node (grant.manage)", operations::lift_halt)
        // Deployments
        .route("GET",    "/api/v1/nodes/{id}/deploy",               SignedIn, NO, "How a node is deployed, what is live, and how its deployments went (view)", operations::deploy)
        .route("PUT",    "/api/v1/nodes/{id}/deploy/definition",    SignedIn, REAUTH, "Say how a node is deployed: its commands (node.manage)", operations::put_definition)
        .route("DELETE", "/api/v1/nodes/{id}/deploy/definition",    SignedIn, REAUTH, "Remove a node's deployment commands (node.manage)", operations::delete_definition)
        .route("GET",    "/api/v1/nodes/{id}/deploy/windows",       SignedIn, NO, "What is set about when deployments happen on a node, and whether one could start now (view)", deploys::windows)
        .route("POST",   "/api/v1/nodes/{id}/deploy/windows",       SignedIn, REAUTH, "Say when deployments happen on a node and below: a period with none, or the hours they are let through (grant.manage)", deploys::set_window)
        .route("DELETE", "/api/v1/deploy/windows/{id}",             SignedIn, REAUTH, "Take back what was said about when deployments happen (grant.manage)", deploys::lift_window)
        .route("GET",    "/api/v1/nodes/{id}/deploy/groups",        SignedIn, NO, "The groups of nodes deployed together that are kept on a node or include it (view)", deploys::groups)
        .route("POST",   "/api/v1/nodes/{id}/deploy/groups",        SignedIn, REAUTH, "Name the nodes that are deployed together, in order (node.manage)", deploys::save_group)
        .route("DELETE", "/api/v1/deploy/groups/{id}",              SignedIn, REAUTH, "Remove a group of nodes deployed together (node.manage)", deploys::delete_group)
        .route("POST",   "/api/v1/deploy/groups/{id}/deployments",  SignedIn, NO, "Deploy a version to every node of a group, in order (deploy.script on each)", deploys::deploy_group)
        .route("POST",   "/api/v1/nodes/{id}/deployments",          SignedIn, NO, "Deploy a version to a node, or go back to the one before (deploy.script)", operations::start_deployment)
        // The timeline
        .route("GET",    "/api/v1/timeline",                        SignedIn, NO, "What happened, newest first: turns, and what else was done to the nodes asked about", timeline::timeline)
        .route("GET",    "/api/v1/turns/steps",                     SignedIn, NO, "Steps of turns whose command or output holds a text (transcript.read, or one's own)", timeline::steps)
        .route("GET",    "/api/v1/turns/files",                     SignedIn, NO, "The turns that changed a file", timeline::files)
        .route("GET",    "/api/v1/turns/{id}",                      SignedIn, NO, "One turn; what was said in it for its owner and for transcript.read", timeline::get)
        .route("POST",   "/api/v1/turns/{id}/revert",               SignedIn, NO, "Undo a turn on its session's branch (the session's owner)", timeline::revert)
        .route("POST",   "/api/v1/turns/{id}/redact",               SignedIn, REAUTH, "Remove something from a turn's record, for everyone (transcript.manage)", timeline::redact)
        .route("GET",    "/api/v1/nodes/{id}/deploy/changes",       SignedIn, NO, "The deliveries between two versions deployed to a node (view)", timeline::changes_between)
        // Deliveries
        .route("GET",    "/api/v1/discovery",                       SignedIn, NO, "What was found on machines the caller sees: waiting, left off, or on the map", discovery::list)
        .route("POST",   "/api/v1/discovery/confirm",               SignedIn, NO, "Put found items on the map: each becomes a node or is tied to one (node.manage where it goes)", discovery::confirm)
        .route("POST",   "/api/v1/discovery/ignore",                SignedIn, NO, "Leave found items off the map (node.manage on the machine)", discovery::ignore)
        .route("POST",   "/api/v1/discovery/restore",               SignedIn, NO, "Offer items again that were left off (node.manage on the machine)", discovery::restore)
        .route("GET",    "/api/v1/map/state",                       SignedIn, NO, "How the map differs from what is there, node by node", discovery::map_state)
        .route("GET",    "/api/v1/nodes/{id}/watch",                SignedIn, NO, "The files a machine keeps an eye on, and what it last said of each (view)", discovery::watch)
        .route("PUT",    "/api/v1/nodes/{id}/watch",                SignedIn, NO, "Say which files a machine keeps an eye on (node.manage)", discovery::put_watch)
        .route("GET",    "/api/v1/admin/alert-sources",             Platform, NO, "Where alerts come from, and the alerts that name no known node", incidents::sources)
        .route("POST",   "/api/v1/admin/alert-sources",             Platform, REAUTH, "Add a place alerts come from; its token is shown once", incidents::create_source)
        .route("DELETE", "/api/v1/admin/alert-sources/{id}",        Platform, REAUTH, "Remove a place alerts come from, and its alerts", incidents::delete_source)
        .route("POST",   "/api/v1/hooks/alerts/{id}",               Public,   NO, "Where a monitoring tool sends alerts, with its source's token", incidents::hook)
        .route("GET",    "/api/v1/incidents",                       SignedIn, NO, "Incidents about nodes the caller sees, and the alerts firing there", incidents::list)
        .route("POST",   "/api/v1/incidents",                       SignedIn, NO, "Open an incident about a node (view)", incidents::create)
        .route("GET",    "/api/v1/incidents/{id}",                  SignedIn, NO, "One incident: what was said, its alerts, its nodes", incidents::get)
        .route("PATCH",  "/api/v1/incidents/{id}",                  SignedIn, NO, "Change an incident or say something on it", incidents::patch)
        .route("POST",   "/api/v1/incidents/{id}/nodes",            SignedIn, NO, "Say an incident is about one more node", incidents::add_node)
        .route("DELETE", "/api/v1/incidents/{id}/nodes/{node}",     SignedIn, NO, "Say an incident is not about a node after all", incidents::remove_node)
        .route("GET",    "/api/v1/packs",                           SignedIn, NO, "The content packs that are installed, and their templates", packs::list)
        .route("POST",   "/api/v1/admin/packs/inspect",             Platform, NO, "Read a content pack and say what it holds and what is wrong with it", packs::inspect)
        .route("POST",   "/api/v1/admin/packs",                     Platform, REAUTH, "Install a content pack, or a newer version of one", packs::install)
        .route("DELETE", "/api/v1/admin/packs/{id}",                Platform, REAUTH, "Remove a content pack nothing is made from any more", packs::remove)
        .route("GET",    "/api/v1/extensions",                      SignedIn, NO, "The extension modules that are installed, and what each adds", extensions::list)
        .route("POST",   "/api/v1/admin/extensions/inspect",        Platform, NO, "Read a module's package and say what it is, what it asks for and who signed it", extensions::inspect)
        .route("POST",   "/api/v1/admin/extensions",                Platform, REAUTH, "Install an extension module, or another version of one", extensions::install)
        .route("GET",    "/api/v1/admin/extension-index",           Platform, NO, "The modules the index named in the settings lists", extensions::index)
        .route("POST",   "/api/v1/admin/extension-index/inspect",   Platform, NO, "Fetch a module the index lists and say what it is", extensions::inspect_listed)
        .route("POST",   "/api/v1/admin/extension-index/install",   Platform, REAUTH, "Fetch a module the index lists and install it", extensions::install_listed)
        .route("DELETE", "/api/v1/admin/extensions/{id}",           Platform, REAUTH, "Remove an extension module from the server and every machine", extensions::remove)
        .route("PUT",    "/api/v1/admin/extensions/{id}/machines/{agent}", Platform, REAUTH, "Switch a module on for one machine", extensions::enable)
        .route("DELETE", "/api/v1/admin/extensions/{id}/machines/{agent}", Platform, NO, "Switch a module off for one machine", extensions::disable)
        .route("GET",    "/api/v1/nodes/{id}/extension-operations", SignedIn, NO, "What extension modules can be asked to do to a node (view)", extensions::offered)
        .route("POST",   "/api/v1/nodes/{id}/from-template",        SignedIn, REAUTH, "Make the nodes of a pack's template under a node (node.manage)", packs::apply)
        .route("GET",    "/api/v1/nodes/{id}/tree-file",            SignedIn, NO, "The nodes below a node and their connections, as a file (view)", packs::export)
        .route("POST",   "/api/v1/nodes/{id}/tree-file",            SignedIn, NO, "Read a file of nodes back under a node: creates and changes, never deletes (node.manage)", packs::import)
        // A person's own browser
        .route("GET",    "/api/v1/browser",                         SignedIn, NO, "One's own browser, and what one's sessions' AI did in it", browser::mine)
        .route("POST",   "/api/v1/browser/open",                    SignedIn, NO, "Open one's browser, making it the first time (browser.use on its machine); an address that works once", browser::open)
        .route("POST",   "/api/v1/browser/seen",                    SignedIn, NO, "Say that one's browser is being looked at", browser::seen)
        .route("POST",   "/api/v1/browser/stop",                    SignedIn, NO, "Stop one's browser; what it is signed in to stays", browser::stop)
        .route("DELETE", "/api/v1/browser",                         SignedIn, REAUTH, "Remove one's browser with everything it is signed in to", browser::remove)
        .route("POST",   "/api/v1/browser/visit",                   SignedIn, NO, "Open an address, or where a node is entered, in a page of one's browser", browser::visit)
        .route("PUT",    "/api/v1/browser/ai",                      SignedIn, NO, "Let one's own sessions act in one's browser (browser.ai_control), or keep them out again", browser::let_ai)
        .route("POST",   "/api/v1/browser/asks/{id}",               SignedIn, NO, "Answer a session's AI that asked before acting in one's browser", browser::answer)
        .route("GET",    "/api/v1/browser/visits",                  SignedIn, NO, "Where one's browser went, as kept", browser::visits)
        .route("GET",    "/api/v1/entrances",                       SignedIn, NO, "Where the nodes one sees are entered", browser::entrances)
        .route("GET",    "/api/v1/browsers",                        SignedIn, NO, "Other people's browsers on machines one manages: whose and how, nothing of what is in them", browser::list)
        .route("POST",   "/api/v1/browsers/{id}/stop",              SignedIn, NO, "Stop someone's browser (grant.manage on its machine)", browser::stop_one)
        .route("DELETE", "/api/v1/browsers/{id}",                   SignedIn, REAUTH, "Remove someone's browser with what it holds (grant.manage on its machine)", browser::remove_one)
        .route("GET",    "/api/v1/admin/browsers/{id}/visits",      Platform, NO, "Where someone's browser went, as kept", browser::visits_of)
        .route("GET",    "/api/v1/memory",                          SignedIn, NO, "Entries of the shared memory on nodes whose memory the caller may read", memory::list)
        .route("GET",    "/api/v1/memory/{id}",                     SignedIn, NO, "One entry, and who was handed it", memory::get)
        .route("POST",   "/api/v1/nodes/{id}/memory",               SignedIn, NO, "Write an entry to a node's memory: in effect at once or a proposal (memory.write)", memory::write)
        .route("GET",    "/api/v1/nodes/{id}/memory/export",        SignedIn, NO, "What a node and below remember, as markdown (memory.read)", memory::export)
        .route("POST",   "/api/v1/memory/{id}/approve",             SignedIn, NO, "Let a proposed entry take effect (memory.approve)", memory::approve)
        .route("POST",   "/api/v1/memory/{id}/reject",              SignedIn, NO, "Send a proposed entry back (memory.approve)", memory::reject)
        .route("POST",   "/api/v1/memory/{id}/revoke",              SignedIn, NO, "Take an entry back: no session is told it any more (memory.approve)", memory::revoke)
        .route("POST",   "/api/v1/memory/{id}/restore",             SignedIn, NO, "Bring back an entry that was taken back or marked out of date (memory.approve)", memory::restore)
        .route("POST",   "/api/v1/memory/{id}/confirm",             SignedIn, NO, "Say that an entry still holds after a file it names changed (memory.approve)", memory::confirm)
        .route("POST",   "/api/v1/memory/{id}/stale",               SignedIn, NO, "Mark an entry as out of date (memory.write)", memory::stale)
        .route("POST",   "/api/v1/memory/{id}/merge",               SignedIn, NO, "Fold an entry into another that says the same (memory.approve)", memory::merge)
        .route("GET",    "/api/v1/nodes/{id}/manual",               SignedIn, NO, "A node's manual page (memory.read), and its versions for whoever writes it", memory::manual)
        .route("POST",   "/api/v1/nodes/{id}/manual",               SignedIn, NO, "Write a node's manual page: published for memory.approve, a draft otherwise (memory.write)", memory::manual_write)
        .route("GET",    "/api/v1/manual-versions/{id}",            SignedIn, NO, "One version of a manual page, in full", memory::manual_version)
        .route("POST",   "/api/v1/manual-versions/{id}/publish",    SignedIn, NO, "Publish a version of a manual page (memory.approve)", memory::manual_publish)
        .route("POST",   "/api/v1/manual-versions/{id}/reject",     SignedIn, NO, "Send a draft of a manual page back (memory.approve)", memory::manual_reject)
        .route("GET",    "/api/v1/handovers",                       SignedIn, NO, "Work handed over: one's own, for oneself, and for whoever takes it", handover::list)
        .route("GET",    "/api/v1/handovers/{id}",                  SignedIn, NO, "One handover, with where the work stands", handover::get)
        .route("POST",   "/api/v1/sessions/{id}/handover",          SignedIn, NO, "Hand a session's work to someone else (the session's owner)", handover::give)
        .route("POST",   "/api/v1/handovers/{id}/withdraw",         SignedIn, NO, "Take a handover back (whoever gave it)", handover::withdraw)
        .route("GET",    "/api/v1/nodes/{id}/report",               SignedIn, NO, "What was done on a node and below in the last days, as markdown (view)", reports::weekly)
        .route("GET",    "/api/v1/nodes/{id}/deploy/notes",         SignedIn, NO, "Release notes between two versions deployed to a node (view)", reports::release_notes)
        .route("GET",    "/api/v1/deliveries",                      SignedIn, NO, "Deliveries on nodes the caller sees, and their own", deliveries::list)
        .route("GET",    "/api/v1/deliveries/{id}",                 SignedIn, NO, "One delivery: its turns, what the checks said, the change", deliveries::get)
        .route("POST",   "/api/v1/sessions/{id}/deliveries",        SignedIn, NO, "Submit a session's work to be merged (the session's owner)", deliveries::submit)
        .route("POST",   "/api/v1/deliveries/{id}/approve",         SignedIn, NO, "Approve a delivery: it is merged (deliver.approve; one's own only where the node says so)", deliveries::approve)
        .route("POST",   "/api/v1/deliveries/{id}/reject",          SignedIn, NO, "Send a delivery back unmerged (deliver.approve)", deliveries::reject)
        .route("POST",   "/api/v1/deliveries/{id}/comments",        SignedIn, NO, "Remark on a delivery, or on a line of its change (whoever may read it)", deliveries::comment)
        .route("DELETE", "/api/v1/delivery-comments/{id}",          SignedIn, NO, "Take back a remark of one's own", deliveries::remove_comment)
        .route("GET",    "/api/v1/deliveries/{id}/instruction",     SignedIn, NO, "What the session's AI would be told about a delivery, word for word (the session's owner)", deliveries::instruction)
        .route("POST",   "/api/v1/deliveries/{id}/hand",            SignedIn, NO, "Have the session's AI told what a review asked for, or to bring its branch up to date (the session's owner)", deliveries::hand)
        .route("POST",   "/api/v1/deliveries/{id}/withdraw",        SignedIn, NO, "Take a delivery back (whoever sent it, or grant.manage)", deliveries::withdraw)
        .route("GET",    "/api/v1/nodes/{id}/delivery-definition",  SignedIn, NO, "How deliveries on a node are checked and approved (view)", deliveries::get_definition)
        .route("PUT",    "/api/v1/nodes/{id}/delivery-definition",  SignedIn, REAUTH, "Say how deliveries on a node and below are checked and approved (grant.manage)", deliveries::put_definition)
        .route("DELETE", "/api/v1/nodes/{id}/delivery-definition",  SignedIn, REAUTH, "Remove a node's delivery definition (grant.manage)", deliveries::delete_definition)
        // What a session serves
        .route("POST",   "/api/v1/sessions/{id}/preview",           SignedIn, NO, "Open what a session serves on one of its ports (whoever may look at the session)", sessions::preview)
        // Work items
        .route("GET",    "/api/v1/work-items",                      SignedIn, NO, "Work items about nodes the caller sees, and their own", work::list)
        .route("POST",   "/api/v1/work-items",                      SignedIn, NO, "Make a work item about a node (view)", work::create)
        .route("GET",    "/api/v1/work-items/{id}",                 SignedIn, NO, "One work item and what belongs to it", work::get)
        .route("PATCH",  "/api/v1/work-items/{id}",                 SignedIn, NO, "Change a work item's title, state or who answers for it", work::patch)
        .route("POST",   "/api/v1/work-items/{id}/links",           SignedIn, NO, "Link a node, a session, a delivery or a deployment to a work item", work::link)
        .route("DELETE", "/api/v1/work-items/{id}/links/{kind}/{ref}", SignedIn, NO, "Take a link of a work item away", work::unlink)
        // Audit
        .route("GET",    "/api/v1/events",                          SignedIn, NO, "The history of a node and below (audit.read)", audit::events)
}
