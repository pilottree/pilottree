// The platform's administration: accounts, invitations, settings, the
// platform's own events, the server's health and its own version.
import { useEffect, useRef, useState } from "react";

import { type EventRow, type Subjects, del, get, patch, post } from "../api";
import type { Session } from "../app";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Tabs, TextInput, Time, useAction, useLoad, usePoll } from "../ui";
import { Agents, Backups } from "./fleet";
import { EventTable } from "./tree";
import { ServicesAdmin } from "./automation";
import { ExtensionsAdmin } from "./extensions";
import { AlertSources, PacksAdmin } from "./map";

interface Account {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  status: string;
  linux_username: string | null;
  last_login_at: string | null;
  has_totp: boolean;
  passkeys: number;
  sessions: number;
  roles: string[];
}

export function AdminPage({ session, path }: { session: Session; path: string }) {
  const { t } = useI18n();
  const tab = path.split("/")[2] ?? "accounts";
  const tabs = ["accounts", "invites", "services", "agents", "packs", "extensions", "alerts", "backups", "settings", "events", "health"].map((id) => ({
    id,
    label: t(`admin.tab.${id}`),
    to: id === "accounts" ? "/admin" : `/admin/${id}`,
  }));
  return (
    <>
      <h1>{t("admin.title")}</h1>
      <p className="hint">{t("admin.intro")}</p>
      <Tabs tabs={tabs} current={tab} />
      {tab === "accounts" && <Accounts session={session} />}
      {tab === "invites" && <Invites session={session} />}
      {tab === "agents" && <Agents />}
      {tab === "packs" && <PacksAdmin />}
      {tab === "extensions" && <ExtensionsAdmin />}
      {tab === "services" && <ServicesAdmin />}
      {tab === "alerts" && <AlertSources />}
      {tab === "backups" && <Backups />}
      {tab === "settings" && <Settings />}
      {tab === "events" && <PlatformEvents session={session} />}
      {tab === "health" && <Health />}
    </>
  );
}

function Accounts({ session }: { session: Session }) {
  const { t } = useI18n();
  const accounts = useLoad(() => get<{ accounts: Account[] }>("/api/v1/admin/accounts"), []);
  const [open, setOpen] = useState<Account | null>(null);
  if (!accounts.data) return <Loading of={accounts} />;
  return (
    <section className="card">
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>{t("admin.account")}</th>
              <th>{t("admin.status")}</th>
              <th>{t("admin.secondFactor")}</th>
              <th>{t("admin.roles")}</th>
              <th>{t("admin.lastSignIn")}</th>
              <th>{t("admin.sessions")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {accounts.data.accounts.map((account) => (
              <tr key={account.id}>
                <td>
                  {account.display_name}
                  <div className="hint">{account.username}</div>
                </td>
                <td>
                  <span className={`badge status-${account.status}`}>{label(t, "accountStatus", account.status)}</span>
                </td>
                <td>{account.has_totp ? t("admin.totp") : <span className="muted">{t("admin.none")}</span>}</td>
                <td>{account.roles.map((role) => label(t, "role", role)).join(", ")}</td>
                <td>
                  <Time at={account.last_login_at} zone={session.account.timezone} />
                </td>
                <td>{account.sessions}</td>
                <td>
                  <Button onClick={() => setOpen(account)}>{t("admin.manage")}</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && (
        <AccountDialog
          session={session}
          account={open}
          onClose={() => {
            setOpen(null);
            accounts.reload();
          }}
        />
      )}
    </section>
  );
}

function AccountDialog({ session, account, onClose }: { session: Session; account: Account; onClose: () => void }) {
  const { t } = useI18n();
  const sessions = useLoad(
    () => get<{ sessions: { id: string; ip: string | null; user_agent: string | null; last_seen_at: string }[] }>(`/api/v1/admin/accounts/${account.id}/sessions`),
    [account.id],
  );
  const [link, setLink] = useState<string | null>(null);
  const action = useAction();
  const base = `/api/v1/admin/accounts/${account.id}`;
  const self = account.id === session.account.id;
  const isAdmin = account.roles.includes("platform_admin");
  const then = (call: () => Promise<unknown>) => async () => {
    await call();
    onClose();
  };
  return (
    <Dialog title={`${account.display_name} (${account.username})`} onClose={onClose} wide>
      <h3>{t("admin.sessions")}</h3>
      <Loading of={sessions} />
      {sessions.data?.sessions.length === 0 && <p className="muted">{t("admin.noSessions")}</p>}
      <ul className="plain">
        {sessions.data?.sessions.map((item) => (
          <li key={item.id} className="row">
            <span>
              {item.ip ?? "—"} · <Time at={item.last_seen_at} zone={session.account.timezone} />
              <div className="hint">{item.user_agent}</div>
            </span>
            <Button onClick={() => action.run(async () => (await del(`/api/v1/admin/sessions/${item.id}`), sessions.reload()))}>{t("admin.signOutDevice")}</Button>
          </li>
        ))}
      </ul>
      {link && (
        <>
          <p>{t("admin.resetLink")}</p>
          <Copyable text={link} />
        </>
      )}
      <ErrorText error={action.error} />
      <div className="actions wrap">
        <Button disabled={action.busy} onClick={() => action.run(async () => (await del(`${base}/sessions`), sessions.reload()))}>
          {t("admin.signOutEverywhere")}
        </Button>
        {!self && account.status !== "disabled" && (
          <ConfirmButton
            title={t("admin.reset")}
            message={t("admin.resetAsk", { name: account.display_name })}
            confirmLabel={t("admin.reset")}
            kind="danger"
            action={async () => setLink((await post<{ url: string }>(`${base}/reset-credentials`)).url)}
          >
            {t("admin.reset")}
          </ConfirmButton>
        )}
        {!self && account.status === "disabled" && (
          <Button disabled={action.busy} onClick={() => action.run(then(() => post(`${base}/enable`)))}>
            {t("admin.enable")}
          </Button>
        )}
        {!self && account.status !== "disabled" && (
          <ConfirmButton
            title={t("admin.disable")}
            message={t("admin.disableAsk", { name: account.display_name })}
            confirmLabel={t("admin.disable")}
            kind="danger"
            action={then(() => post(`${base}/disable`))}
          >
            {t("admin.disable")}
          </ConfirmButton>
        )}
        {account.status === "active" && !isAdmin && (
          <ConfirmButton
            title={t("admin.makeAdmin")}
            message={t("admin.makeAdminAsk", { name: account.display_name })}
            confirmLabel={t("admin.makeAdmin")}
            action={then(() => post("/api/v1/admin/platform-admins", { account_id: account.id }))}
          >
            {t("admin.makeAdmin")}
          </ConfirmButton>
        )}
        {isAdmin && (
          <ConfirmButton
            title={t("admin.removeAdmin")}
            message={t("admin.removeAdminAsk", { name: account.display_name })}
            confirmLabel={t("admin.removeAdmin")}
            kind="danger"
            action={then(() => del(`/api/v1/admin/platform-admins/${account.id}`))}
          >
            {t("admin.removeAdmin")}
          </ConfirmButton>
        )}
        {!self && (
          <ConfirmButton
            title={t("admin.delete")}
            message={t("admin.deleteAsk", { name: account.display_name })}
            confirmLabel={t("admin.delete")}
            kind="danger"
            action={then(() => del(base))}
          >
            {t("admin.delete")}
          </ConfirmButton>
        )}
        <Button onClick={onClose}>{t("common.close")}</Button>
      </div>
    </Dialog>
  );
}

function Invites({ session }: { session: Session }) {
  const { t } = useI18n();
  const invites = useLoad(
    () => get<{ invites: { id: string; kind: string; display_name: string | null; for_username: string | null; created_by: string | null; expires_at: string }[] }>("/api/v1/admin/invites"),
    [],
  );
  const subjects = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const [name, setName] = useState("");
  const [roles, setRoles] = useState<string[]>([]);
  const [link, setLink] = useState<string | null>(null);
  const create = useAction();
  if (!invites.data || !subjects.data) return <Loading of={invites.error ? invites : subjects} />;
  return (
    <>
      <section className="card">
        <h2>{t("invites.new")}</h2>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            await create.run(async () => {
              const created = await post<{ url: string }>("/api/v1/admin/invites", { display_name: name || null, roles });
              setLink(created.url);
              setName("");
              invites.reload();
            });
          }}
        >
          <Field label={t("entry.displayName")} hint={t("invites.nameHint")}>
            <TextInput value={name} onChange={setName} />
          </Field>
          <div className="field">
            <span className="field-label">{t("invites.roles")}</span>
            {subjects.data.roles.map((role) => (
              <label key={role.id} className="check">
                <input
                  type="checkbox"
                  checked={roles.includes(role.id)}
                  onChange={(event) => setRoles(event.target.checked ? [...roles, role.id] : roles.filter((id) => id !== role.id))}
                />
                {label(t, "role", role.name)}
              </label>
            ))}
            <span className="hint">{t("invites.rolesHint")}</span>
          </div>
          <ErrorText error={create.error} />
          <div className="actions">
            <Button type="submit" kind="primary" disabled={create.busy}>
              {t("invites.create")}
            </Button>
          </div>
        </form>
        {link && (
          <>
            <p>{t("invites.link")}</p>
            <Copyable text={link} />
          </>
        )}
      </section>
      <section className="card">
        <h2>{t("invites.pending")}</h2>
        {invites.data.invites.length === 0 && <p className="muted">{t("invites.none")}</p>}
        <ul className="plain">
          {invites.data.invites.map((invite) => (
            <li key={invite.id} className="row">
              <span>
                {invite.kind === "reset" ? t("invites.resetFor", { name: invite.for_username ?? "" }) : (invite.display_name ?? t("invites.unnamed"))}
                <div className="hint">
                  {t("invites.expires")} <Time at={invite.expires_at} zone={session.account.timezone} />
                </div>
              </span>
              <ConfirmButton
                title={t("invites.withdraw")}
                message={t("invites.withdrawAsk")}
                confirmLabel={t("invites.withdraw")}
                kind="danger"
                action={async () => {
                  await del(`/api/v1/admin/invites/${invite.id}`);
                  invites.reload();
                }}
              >
                {t("invites.withdraw")}
              </ConfirmButton>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}

const NUMERIC_SETTINGS = [
  "session_idle_minutes",
  "session_absolute_hours",
  "lockout_threshold",
  "source_lockout_threshold",
  "lockout_minutes",
  "password_min_length",
  "invite_hours",
  "agent_heartbeat_seconds",
  "agent_inventory_seconds",
  "agent_offline_minutes",
  "agent_update_confirm_seconds",
  "backup_interval_hours",
  "backup_keep",
  "work_sessions_per_account",
  "work_session_idle_stop_hours",
  "work_session_keep_days",
  "work_session_disk_warn_mb",
  "approval_wait_minutes",
  "approval_standing_hours",
  "delivery_wait_minutes",
  "preview_minutes",
  "retention_content_days",
  "retention_output_days",
  "browser_idle_minutes",
];

/** Settings that are rules, one a line. */
const RULE_SETTINGS = ["risk_rules", "verify_rules"];

function Settings() {
  const { t } = useI18n();
  const settings = useLoad(() => get<{ settings: Record<string, number | string> }>("/api/v1/admin/settings"), []);
  // The machines that say they run browsers.
  const agents = useLoad(() => get<{ agents: { id: string; name: string; limits: { browsers?: { max: number } } }[] }>("/api/v1/admin/agents"), []);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const save = useAction();
  const [saved, setSaved] = useState(false);
  if (!settings.data) return <Loading of={settings} />;
  const value = (key: string) => draft[key] ?? String(settings.data!.settings[key] ?? "");
  return (
    <section className="card">
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          setSaved(false);
          const body = Object.fromEntries(Object.entries(draft).map(([key, text]) => [key, NUMERIC_SETTINGS.includes(key) ? Number(text) : text]));
          if (await save.run(() => patch("/api/v1/admin/settings", body))) {
            setDraft({});
            setSaved(true);
            settings.reload();
          }
        }}
      >
        <div className="grid">
          {NUMERIC_SETTINGS.map((key) => (
            <Field key={key} label={label(t, "setting", key)} hint={label(t, "settingHint", key)}>
              <TextInput value={value(key)} onChange={(text) => setDraft({ ...draft, [key]: text })} inputMode="numeric" required />
            </Field>
          ))}
          <Field label={label(t, "setting", "memory_approval")} hint={label(t, "settingHint", "memory_approval")}>
            <select value={value("memory_approval")} onChange={(event) => setDraft({ ...draft, memory_approval: event.target.value })}>
              <option value="review">{t("admin.memoryReview")}</option>
              <option value="auto">{t("admin.memoryAuto")}</option>
            </select>
          </Field>
          <Field label={label(t, "setting", "browser_host")} hint={label(t, "settingHint", "browser_host")}>
            <select value={value("browser_host")} onChange={(event) => setDraft({ ...draft, browser_host: event.target.value })} data-testid="browser-host">
              <option value="">{t("admin.browserNone")}</option>
              {(agents.data?.agents ?? [])
                .filter((agent) => agent.limits.browsers || agent.id === value("browser_host"))
                .map((agent) => (
                  <option key={agent.id} value={agent.id}>
                    {agent.limits.browsers ? t("admin.browserHost", { name: agent.name, max: agent.limits.browsers.max }) : agent.name}
                  </option>
                ))}
            </select>
          </Field>
          <Field label={label(t, "setting", "browser_visit_log")} hint={label(t, "settingHint", "browser_visit_log")}>
            <select value={value("browser_visit_log")} onChange={(event) => setDraft({ ...draft, browser_visit_log: event.target.value })}>
              <option value="on">{t("admin.visitsOn")}</option>
              <option value="off">{t("admin.visitsOff")}</option>
            </select>
          </Field>
        </div>
        <Field label={label(t, "setting", "extension_index")} hint={label(t, "settingHint", "extension_index")}>
          <TextInput value={value("extension_index")} onChange={(text) => setDraft({ ...draft, extension_index: text })} placeholder="https://…/index.json" />
        </Field>
        {RULE_SETTINGS.map((key) => (
          <Field key={key} label={label(t, "setting", key)} hint={label(t, "settingHint", key)}>
            <textarea value={value(key)} onChange={(event) => setDraft({ ...draft, [key]: event.target.value })} rows={7} spellCheck={false} className="rules" />
          </Field>
        ))}
        <ErrorText error={save.error} />
        <div className="actions">
          {saved && <span className="muted">{t("common.saved")}</span>}
          <Button type="submit" kind="primary" disabled={save.busy || Object.keys(draft).length === 0}>
            {t("common.save")}
          </Button>
        </div>
      </form>
    </section>
  );
}

function PlatformEvents({ session }: { session: Session }) {
  const { t } = useI18n();
  const events = useLoad(() => get<{ events: EventRow[] }>("/api/v1/admin/events?limit=200"), []);
  const [report, setReport] = useState<{ intact: boolean; events: number; broken_at: number | null } | null>(null);
  const verify = useAction();
  return (
    <section className="card">
      <p className="hint">{t("admin.eventsIntro")}</p>
      <div className="row">
        <Button disabled={verify.busy} onClick={() => verify.run(async () => setReport(await get("/api/v1/admin/events/verify")))}>
          {t("admin.verify")}
        </Button>
        {report && (
          <span className={report.intact ? "ok" : "error"}>
            {report.intact ? t("admin.chainIntact", { count: report.events }) : t("admin.chainBroken", { seq: report.broken_at ?? 0 })}
          </span>
        )}
      </div>
      <ErrorText error={verify.error} />
      <Loading of={events} />
      {events.data && <EventTable events={events.data.events} zone={session.account.timezone} />}
    </section>
  );
}

function Health() {
  const { t } = useI18n();
  const health = useLoad(() => get<Record<string, string | number | null>>("/api/v1/admin/health"), []);
  if (!health.data) return <Loading of={health} />;
  const rows: [string, string][] = [
    [t("health.version"), String(health.data.version)],
    [t("health.uptime"), t("health.hours", { hours: Math.floor(Number(health.data.uptime_seconds) / 3600) })],
    [t("health.database"), `PostgreSQL ${health.data.postgres} · ${(Number(health.data.database_bytes) / 1048576).toFixed(1)} MB`],
    [t("health.accounts"), String(health.data.accounts)],
    [t("health.sessions"), String(health.data.sessions)],
    [t("health.nodes"), String(health.data.nodes)],
    [t("health.grants"), String(health.data.grants)],
    [t("health.events"), String(health.data.events)],
    [t("health.owner"), health.data.project_owner_missing_from == null ? t("health.ownerPresent") : t("health.ownerMissing")],
  ];
  return (
    <>
      <ServerVersion />
      <section className="card">
        <table>
          <tbody>
            {rows.map(([name, value]) => (
              <tr key={name}>
                <th>{name}</th>
                <td>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}

interface Update {
  version: string;
  host: boolean;
  offered: boolean;
  asked: { what: "check" | "update"; at: string } | null;
  said: {
    installed: string | null;
    newest: string | null;
    newer: boolean;
    checked_at: string | null;
    before: string | null;
    state: string;
    changed_at: string | null;
    error: string | null;
    detail: string | null;
  } | null;
}

// How long the host may leave a request lying before the console says so.
const UNANSWERED_MS = 20000;

// Which release runs, which is the newest as far as the server's host was
// asked, and the two things the host can be asked: to look, and to install
// it. The server itself fetches nothing and replaces nothing.
function ServerVersion() {
  const { t } = useI18n();
  const poll = usePoll(() => get<Update>("/api/v1/admin/update"), [], 2000);
  // While the server is away being replaced, what it last said stays.
  const last = useRef<Update | null>(null);
  if (poll.data) last.current = poll.data;
  const update = last.current;
  const away = !poll.data && !poll.loading && Boolean(poll.error);
  // The version this page was loaded from: a newer server serves a newer console.
  const loaded = useRef<string | null>(null);
  useEffect(() => {
    if (update && loaded.current == null) loaded.current = update.version;
  }, [update]);
  const act = useAction();
  if (!update) return poll.error ? <ErrorText error={poll.error} /> : null;
  const said = update.said;
  const state = said?.state ?? "idle";
  const working = state !== "idle" && state !== "failed";
  const busy = act.busy || working || update.asked != null;
  const unanswered = update.asked != null && Date.now() - new Date(update.asked.at).getTime() > UNANSWERED_MS;
  const ask = (path: string) => act.run(() => post(path));
  return (
    <section className="card" data-testid="server-version">
      <h2>{t("update.title")}</h2>
      <p>
        <span data-testid="update-runs">{t("update.runs", { version: update.version })}</span>{" "}
        {said?.newest != null &&
          (said.newer ? (
            <strong data-testid="update-newest">{t("update.out", { version: said.newest })}</strong>
          ) : (
            <span data-testid="update-newest">{t("update.isNewest")}</span>
          ))}
      </p>
      {loaded.current != null && loaded.current !== update.version && (
        <p className="warning" data-testid="update-reload">
          {t("update.reloadHint", { version: update.version })}{" "}
          <Button onClick={() => window.location.reload()}>{t("update.reload")}</Button>
        </p>
      )}
      {said?.before != null && said.installed === update.version && state === "idle" && (
        <p className="muted" data-testid="update-done">
          {t("update.done", { before: said.before })} <Link to="/admin/agents">{t("update.agents")}</Link>
        </p>
      )}
      {update.offered ? (
        <>
          {working && (
            <p className="warning" data-testid="update-state">
              {t(`update.state.${state}`, { version: said?.newest ?? "" })}
            </p>
          )}
          {away && working && <p className="muted">{t("update.away")}</p>}
          {!working && update.asked != null && (
            <p className="muted" data-testid="update-asked">
              {unanswered ? t("update.unanswered") : t("update.asked")}
            </p>
          )}
          {state === "failed" && (
            <p className="error" data-testid="update-failed">
              {t.has(`update.error.${said?.error}`) ? t(`update.error.${said?.error}`) : t("update.error.other")}
              {said?.detail && (
                <>
                  {" "}
                  <code>{said.detail}</code>
                </>
              )}
            </p>
          )}
          <ErrorText error={act.error} />
          <div className="actions">
            <Button disabled={busy} onClick={() => ask("/api/v1/admin/update/check")}>
              {said?.checked_at ? t("update.checkAgain") : t("update.check")}
            </Button>
            {said?.newer && said.newest != null && (
              <ConfirmButton
                kind="primary"
                title={t("update.start", { version: said.newest })}
                message={t("update.startAsk", { version: said.newest })}
                confirmLabel={t("update.start", { version: said.newest })}
                disabled={busy}
                action={() => post("/api/v1/admin/update")}
              >
                {t("update.start", { version: said.newest })}
              </ConfirmButton>
            )}
            {said?.checked_at && (
              <span className="muted">
                {t("update.checked")} <Time at={said.checked_at} />
              </span>
            )}
          </div>
          <p className="hint">{t("update.checkHint")}</p>
        </>
      ) : (
        update.host && (
          <div data-testid="update-enable">
            <p className="hint">{t("update.notOffered")}</p>
            <Copyable text="sudo sh update/update.sh enable" />
            <p className="hint">{t("update.byHand")}</p>
            <Copyable text="sh update/update.sh now" />
          </div>
        )
      )}
    </section>
  );
}
