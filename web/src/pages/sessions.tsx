// Sessions: one's own page of what is waiting, the sessions about a node,
// starting one, and the terminal that is a session.
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { type MutableRefObject, useEffect, useRef, useState } from "react";

import { ApiError, del, get, patch, post, put } from "../api";
import { type Translate, label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";
import { bytes } from "./agent";
import { LinkToWork } from "./delivery";
import { ApprovalsBrief } from "./operations";
import { HandOver, type Handover, type HomeKnowledge, HomeKnowledgeCards, HandoverPage } from "./memory";
import { type SessionExtras, SessionWork } from "./timeline";

export interface Session {
  id: string;
  name: string;
  owner: { id: string; username: string; display_name: string };
  mine: boolean;
  node_id: string;
  node_name: string;
  agent_id: string;
  machine_node_id: string;
  machine_name: string;
  machine_online: boolean;
  machine_production: boolean;
  runtime: string;
  desired: "running" | "stopped" | "archived";
  state: string;
  /** Its runtime waits for its person to sign in to it: the page to open
   * (empty until the machine has read it off the runtime's screen) and,
   * for a runtime that signs in that way, a code to enter there. Only on
   * one's own session. */
  sign_in?: { link: string; code: string } | null;
  detail: string;
  watchable: boolean;
  branch: string;
  base: string;
  port_base: number | null;
  port_count: number | null;
  disk_bytes: number | null;
  ahead: number | null;
  dirty: boolean | null;
  limited: boolean;
  activity_at: string | null;
  created_at: string;
  stopped_at: string | null;
  archived_at: string | null;
  purging: boolean;
  purge_error: string | null;
  can: { attach: boolean; watch: boolean; start: boolean; stop: boolean; archive: boolean; purge: boolean; configure: boolean; deliver?: boolean; preview?: boolean; hand_over?: boolean };
  /** Its work handed to someone, and the work it carries on. */
  handover?: { id: string; state: string; to: string | null; taken_by: string | null; error: string } | null;
  carries_on?: { id: string; from: string; session_name: string } | null;
}

interface Setup {
  repository_url: string;
  default_branch: string;
  command: string;
  env: Record<string, string>;
  cache: Record<string, string>;
  database: boolean;
  tools: string[];
}

interface Machine {
  agent_id: string;
  node_id: string;
  name: string;
  online: boolean;
  production: boolean;
  isolation: string;
  runtimes: { key: string; name: string; machine?: string }[];
  database: boolean;
  secret_backends: string[];
  limited: boolean;
}

interface Options {
  allowed: boolean;
  machines: Machine[];
  setup: { node_id: string; definition: Setup } | null;
  secrets: string[];
  running: number;
  limit: number;
}

export function StateBadge({ session }: { session: Pick<Session, "state" | "machine_online" | "desired" | "sign_in"> }) {
  const { t } = useI18n();
  // What a machine that cannot be reached last said is not what is so now.
  const away = !session.machine_online && session.desired === "running";
  const state = session.sign_in ? "sign_in" : session.state;
  return (
    <span className={`badge session-${away ? "away" : state}`} data-testid="session-state">
      {away ? t("session.state.away") : label(t, "session.state", state)}
    </span>
  );
}

// ── one's own page ──────────────────────────────────────────────────────

interface Home extends HomeKnowledge {
  sessions: {
    id: string;
    name: string;
    state: string;
    detail: string;
    runtime: string;
    node_id: string;
    node_name: string;
    machine_name: string;
    machine_online: boolean;
    activity_at: string | null;
    needs_me: boolean;
  }[];
  waiting_for_me: number;
  work_items: { id: string; title: string; status: string; updated_at: string }[];
  attention: { failed_sessions: number; failed_deliveries: number; machines_offline: { agent_id: string; name: string }[]; unread_notifications: number };
  deliveries_for_me: HomeDelivery[];
  my_deliveries: HomeDelivery[];
  approvals: { id: string; node_name: string; summary: string; by: string; ai: boolean; risk: string[] }[];
  my_requests_waiting: number;
}

interface HomeDelivery {
  id: string;
  title: string;
  state: string;
  node_name: string;
  session_name: string;
  by: string;
  error: string;
  updated_at: string;
}

function HomeDeliveries({ deliveries }: { deliveries: HomeDelivery[] }) {
  const { t } = useI18n();
  return (
    <ul className="plain">
      {deliveries.map((delivery) => (
        <li key={delivery.id}>
          <Link to={`/delivery/${delivery.id}`}>{delivery.title}</Link> <span className={`badge delivery-${delivery.state}`}>{label(t, "delivery.state", delivery.state)}</span>{" "}
          <span className="hint">
            {delivery.by} · {delivery.node_name}
            {delivery.error ? ` · ${delivery.error}` : ""}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function HomePage() {
  const { t } = useI18n();
  const home = usePoll(() => get<Home>("/api/v1/me/home"), [], 5000);
  if (!home.data) return <Loading of={home} />;
  const { sessions, attention, work_items: workItems } = home.data;
  const waiting = sessions.filter((session) => session.needs_me && session.machine_online);
  const rest = sessions.filter((session) => !(session.needs_me && session.machine_online));
  const row = (session: Home["sessions"][number]) => (
    <tr key={session.id}>
      <td>
        <Link to={`/session/${session.id}`}>{session.name}</Link>
      </td>
      <td>
        <StateBadge session={{ ...session, desired: session.state === "stopped" ? "stopped" : "running" }} />
      </td>
      <td>
        <Link to={`/node/${session.node_id}/sessions`}>{session.node_name}</Link>
      </td>
      <td>{session.machine_name}</td>
      <td>
        <Time at={session.activity_at} />
      </td>
    </tr>
  );
  const head = (
    <thead>
      <tr>
        <th>{t("session.name")}</th>
        <th>{t("session.stateLabel")}</th>
        <th>{t("session.about")}</th>
        <th>{t("session.machine")}</th>
        <th>{t("session.lastActive")}</th>
      </tr>
    </thead>
  );
  return (
    <>
      <h1>{t("home.title")}</h1>
      {(attention.failed_sessions > 0 || attention.failed_deliveries > 0 || attention.machines_offline.length > 0 || attention.unread_notifications > 0) && (
        <section className="card attention">
          <h2>{t("home.attention")}</h2>
          <ul>
            {attention.failed_sessions > 0 && <li>{t("home.failed", { count: attention.failed_sessions })}</li>}
            {attention.failed_deliveries > 0 && <li>{t("home.failedDeliveries", { count: attention.failed_deliveries })}</li>}
            {attention.machines_offline.map((machine) => (
              <li key={machine.agent_id}>{t("home.machineAway", { name: machine.name })}</li>
            ))}
            {attention.unread_notifications > 0 && (
              <li>
                <Link to="/account/notifications">{t("home.unread", { count: attention.unread_notifications })}</Link>
              </li>
            )}
          </ul>
        </section>
      )}
      <ApprovalsBrief approvals={home.data.approvals} mine={home.data.my_requests_waiting} />
      <section className="card">
        <h2>{t("home.waiting")}</h2>
        {waiting.length === 0 ? (
          <p className="muted">{t("home.nothingWaiting")}</p>
        ) : (
          <table>
            {head}
            <tbody>{waiting.map(row)}</tbody>
          </table>
        )}
      </section>
      <HomeKnowledgeCards home={home.data} />
      {home.data.deliveries_for_me.length > 0 && (
        <section className="card request" data-testid="deliveries-for-me">
          <h2>{t("home.deliveriesForMe")}</h2>
          <HomeDeliveries deliveries={home.data.deliveries_for_me} />
        </section>
      )}
      {home.data.my_deliveries.length > 0 && (
        <section className="card">
          <h2>{t("home.myDeliveries")}</h2>
          <HomeDeliveries deliveries={home.data.my_deliveries} />
        </section>
      )}
      <section className="card">
        <h2>{t("home.sessions")}</h2>
        {rest.length === 0 ? (
          <p className="muted">{sessions.length === 0 ? t("home.noSessions") : t("home.noOtherSessions")}</p>
        ) : (
          <table>
            {head}
            <tbody>{rest.map(row)}</tbody>
          </table>
        )}
      </section>
      <section className="card">
        <h2>{t("home.workItems")}</h2>
        {workItems.length === 0 ? (
          <p className="muted">{t("home.noWorkItems")}</p>
        ) : (
          <ul>
            {workItems.map((item) => (
              <li key={item.id}>
                <Link to={`/work/${item.id}`}>{item.title}</Link> <span className={`badge work-${item.status}`}>{label(t, "work.status", item.status)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

// ── the sessions about a node ───────────────────────────────────────────

export function SessionsTab({ node, canManage }: { node: { id: string; name?: string }; canManage: boolean }) {
  const { t } = useI18n();
  const [archived, setArchived] = useState(false);
  const list = usePoll(() => get<{ sessions: Session[] }>(`/api/v1/sessions?node=${node.id}&archived=${archived}`), [node.id, archived], 5000);
  const options = useLoad(() => get<Options>(`/api/v1/sessions/options?node=${node.id}`), [node.id]);
  const [starting, setStarting] = useState(false);
  if (!list.data || !options.data) return <Loading of={list.error ? list : options} />;
  const sessions = list.data.sessions;
  return (
    <>
      <section className="card">
        <div className="actions spread">
          <h2>{t("session.title")}</h2>
          <div className="actions">
            <label>
              <input type="checkbox" checked={archived} onChange={(event) => setArchived(event.target.checked)} /> {t("session.showArchived")}
            </label>
            {options.data.allowed && (
              <Button kind="primary" onClick={() => setStarting(true)}>
                {t("session.new")}
              </Button>
            )}
          </div>
        </div>
        {!options.data.allowed && <p className="hint">{t("session.notAllowed")}</p>}
        {sessions.length === 0 ? (
          <p className="muted">{t("session.none")}</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("session.name")}</th>
                <th>{t("session.stateLabel")}</th>
                <th>{t("session.owner")}</th>
                <th>{t("session.about")}</th>
                <th>{t("session.machine")}</th>
                <th>{t("session.lastActive")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sessions.map((session) => (
                <tr key={session.id}>
                  <td>
                    <Link to={`/session/${session.id}`}>{session.name}</Link>
                  </td>
                  <td>
                    <StateBadge session={session} />
                  </td>
                  <td>{session.mine ? t("session.mine") : session.owner.display_name}</td>
                  <td>{session.node_name}</td>
                  <td>
                    {session.machine_name} {session.machine_production && <span className="badge production">{t("tree.production")}</span>}
                  </td>
                  <td>
                    <Time at={session.activity_at} />
                  </td>
                  <td>
                    <SessionActions session={session} onChanged={list.reload} compact />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <SetupCard node={node} canManage={canManage} onChanged={options.reload} />
      {starting && (
        <NewSession
          node={node}
          options={options.data}
          onClose={() => setStarting(false)}
          onStarted={(session) => {
            setStarting(false);
            navigate(`/session/${session.id}`);
          }}
        />
      )}
    </>
  );
}

function NewSession(props: {
  node: { id: string; name?: string };
  options: Options;
  /** The work it carries on: it begins at that branch. */
  handover?: Handover;
  onClose: () => void;
  onStarted: (session: Session) => void;
}) {
  const { t } = useI18n();
  const { options } = props;
  const [agent, setAgent] = useState(options.machines.find((machine) => machine.online)?.agent_id ?? options.machines[0]?.agent_id ?? "");
  const machine = options.machines.find((candidate) => candidate.agent_id === agent);
  const [runtime, setRuntime] = useState(machine?.runtimes[0]?.key ?? "");
  const [name, setName] = useState(props.handover?.session.name ?? "");
  const [base, setBase] = useState("");
  const { run, busy, error } = useAction();
  const setup = options.setup?.definition;
  const chooseMachine = (next: string) => {
    setAgent(next);
    const runtimes = options.machines.find((candidate) => candidate.agent_id === next)?.runtimes ?? [];
    if (!runtimes.some((candidate) => candidate.key === runtime)) setRuntime(runtimes[0]?.key ?? "");
  };
  return (
    <Dialog title={props.handover ? t("handover.take") : t("session.new")} onClose={props.onClose} wide>
      {options.machines.length === 0 ? (
        <>
          <p>{t("session.noMachine")}</p>
          <div className="actions">
            <Button onClick={props.onClose}>{t("common.close")}</Button>
          </div>
        </>
      ) : (
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            let started: Session | undefined;
            const body = { node_id: props.node.id, agent_id: agent, name, runtime, base, handover: props.handover?.id ?? null };
            if (await run(async () => (started = await post<Session>("/api/v1/sessions", body))) && started) props.onStarted(started);
          }}
        >
          <Field label={t("session.name")} hint={t("session.nameHint")}>
            <TextInput value={name} onChange={setName} required autoFocus />
          </Field>
          <Field label={t("session.machine")} hint={machine && !machine.online ? t("session.machineAway") : undefined}>
            <Select
              value={agent}
              onChange={chooseMachine}
              options={options.machines.map((candidate) => ({
                value: candidate.agent_id,
                label: candidate.online ? candidate.name : `${candidate.name} — ${t("agent.status.offline")}`,
              }))}
            />
          </Field>
          <Field label={t("session.runtime")}>
            <Select value={runtime} onChange={setRuntime} options={(machine?.runtimes ?? []).map((candidate) => ({ value: candidate.key, label: candidate.name }))} />
          </Field>
          {props.handover && <p className="hint">{t("handover.startsAt", { branch: props.handover.branch, name: props.handover.from.name })}</p>}
          {setup?.repository_url && !props.handover && (
            <Field label={t("session.base")} hint={t("session.baseHint", { branch: setup.default_branch || t("session.defaultBranch") })}>
              <TextInput value={base} onChange={setBase} />
            </Field>
          )}
          <h3>{t("session.given")}</h3>
          <ul className="plain">
            <li>{setup?.repository_url ? t("session.givenRepository", { url: setup.repository_url }) : t("session.givenEmpty")}</li>
            <li>{machine?.isolation === "users" ? t("session.givenUser") : t("session.givenNoUser")}</li>
            {setup?.database && <li>{machine?.database ? t("session.givenDatabase") : t("session.givenNoDatabase")}</li>}
            <li>{options.secrets.length > 0 ? t("session.givenSecrets", { names: options.secrets.join(", ") }) : t("session.givenNoSecrets")}</li>
            <li>{machine?.limited ? t("session.givenLimits") : t("session.givenNoLimits")}</li>
          </ul>
          {machine?.production && (
            <p className="warning" data-testid="production-machine">
              {t("session.givenProduction", { name: machine.name })}
            </p>
          )}
          <p className="hint">{t("session.count", { running: options.running, limit: options.limit })}</p>
          <ErrorText error={error} />
          <div className="actions">
            <Button onClick={props.onClose}>{t("common.cancel")}</Button>
            <Button type="submit" kind="primary" disabled={busy || !agent || !runtime}>
              {t("session.start")}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

/** Stop, start, archive, remove — whichever the caller may do now. */
function SessionActions({ session, onChanged, compact }: { session: Session; onChanged: () => void; compact?: boolean }) {
  const { t } = useI18n();
  const { run, busy, error } = useAction();
  const act = (verb: string) => run(async () => (await post(`/api/v1/sessions/${session.id}/${verb}`), onChanged()));
  const remove = async (force: boolean) => {
    try {
      await del(`/api/v1/sessions/${session.id}${force ? "?force=true" : ""}`);
    } catch (caught) {
      // Work that is nowhere else: asked about once more, by name.
      if (!force && caught instanceof ApiError && caught.code === "uncommitted_work" && window.confirm(t("session.removeUncommitted"))) {
        await del(`/api/v1/sessions/${session.id}?force=true`);
      } else {
        throw caught;
      }
    }
    onChanged();
  };
  return (
    <div className="actions wrap">
      {compact && session.can.attach && <Link to={`/session/${session.id}`}>{t("session.open")}</Link>}
      {compact && !session.can.attach && session.can.watch && <Link to={`/session/${session.id}`}>{t("session.watch")}</Link>}
      {session.can.start && (
        <Button disabled={busy} onClick={() => act("start")}>
          {t("session.start")}
        </Button>
      )}
      {session.can.stop && (
        <ConfirmButton title={t("session.stop")} message={t("session.stopAsk", { name: session.name })} confirmLabel={t("session.stop")} action={() => post(`/api/v1/sessions/${session.id}/stop`).then(onChanged)}>
          {t("session.stop")}
        </ConfirmButton>
      )}
      {!compact && session.can.archive && (
        <ConfirmButton title={t("session.archive")} message={t("session.archiveAsk", { name: session.name })} confirmLabel={t("session.archive")} action={() => post(`/api/v1/sessions/${session.id}/archive`).then(onChanged)}>
          {t("session.archive")}
        </ConfirmButton>
      )}
      {session.can.purge && (
        <ConfirmButton
          kind="danger"
          title={t("session.remove")}
          message={t("session.removeAsk", { name: session.name, branch: session.branch })}
          confirmLabel={t("session.remove")}
          action={() => remove(false)}
        >
          {t("session.remove")}
        </ConfirmButton>
      )}
      {session.purging && <span className="muted">{session.purge_error ? t("session.removeFailed", { reason: session.purge_error }) : t("session.removing")}</span>}
      <ErrorText error={error} />
    </div>
  );
}

// ── what a node's sessions are given ────────────────────────────────────

const EMPTY_SETUP: Setup = { repository_url: "", default_branch: "", command: "", env: {}, cache: {}, database: false, tools: [] };

const toLines = (pairs: Record<string, string>) =>
  Object.entries(pairs)
    .map(([name, value]) => `${name}=${value}`)
    .join("\n");

function fromLines(text: string): Record<string, string> {
  const pairs: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const at = line.indexOf("=");
    if (at > 0) pairs[line.slice(0, at).trim()] = line.slice(at + 1);
  }
  return pairs;
}

function SetupCard({ node, canManage, onChanged }: { node: { id: string; name?: string }; canManage: boolean; onChanged: () => void }) {
  const { t } = useI18n();
  const setup = useLoad(() => get<{ own: Setup | null; effective: { node_id: string; definition: Setup } | null; can_manage: boolean }>(`/api/v1/nodes/${node.id}/session-setup`), [node.id]);
  const [editing, setEditing] = useState(false);
  if (!setup.data) return <Loading of={setup} />;
  const { own, effective } = setup.data;
  const shown = effective?.definition;
  const reload = () => {
    setup.reload();
    onChanged();
  };
  return (
    <section className="card">
      <div className="actions spread">
        <h2>{t("given.title")}</h2>
        {canManage && <Button onClick={() => setEditing(true)}>{own ? t("given.edit") : t("given.define")}</Button>}
      </div>
      <p className="hint">{t("given.intro")}</p>
      {!shown ? (
        <p className="muted">{t("given.none")}</p>
      ) : (
        <>
          {effective && effective.node_id !== node.id && (
            <p className="hint">
              <Link to={`/node/${effective.node_id}/sessions`}>{t("given.inherited")}</Link>
            </p>
          )}
          <dl className="facts">
            <dt>{t("given.repository")}</dt>
            <dd>{shown.repository_url ? <code>{shown.repository_url}</code> : <span className="muted">{t("given.noRepository")}</span>}</dd>
            {shown.default_branch && (
              <>
                <dt>{t("given.branch")}</dt>
                <dd>
                  <code>{shown.default_branch}</code>
                </dd>
              </>
            )}
            {shown.command && (
              <>
                <dt>{t("given.command")}</dt>
                <dd>
                  <code>{shown.command}</code>
                </dd>
              </>
            )}
            {Object.keys(shown.env).length > 0 && (
              <>
                <dt>{t("given.env")}</dt>
                <dd>
                  <pre>{toLines(shown.env)}</pre>
                </dd>
              </>
            )}
            {Object.keys(shown.cache).length > 0 && (
              <>
                <dt>{t("given.cache")}</dt>
                <dd>
                  <pre>{toLines(shown.cache)}</pre>
                </dd>
              </>
            )}
            <dt>{t("given.database")}</dt>
            <dd>{shown.database ? t("given.databaseYes") : t("given.databaseNo")}</dd>
            {shown.tools.length > 0 && (
              <>
                <dt>{t("given.tools")}</dt>
                <dd>{shown.tools.join(", ")}</dd>
              </>
            )}
          </dl>
        </>
      )}
      {editing && <SetupEditor node={node} own={own} onClose={() => setEditing(false)} onSaved={reload} />}
    </section>
  );
}

function SetupEditor(props: { node: { id: string }; own: Setup | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const start = props.own ?? EMPTY_SETUP;
  const [repository, setRepository] = useState(start.repository_url);
  const [branch, setBranch] = useState(start.default_branch);
  const [command, setCommand] = useState(start.command);
  const [env, setEnv] = useState(toLines(start.env));
  const [cache, setCache] = useState(toLines(start.cache));
  const [database, setDatabase] = useState(start.database);
  const [tools, setTools] = useState(start.tools.join(" "));
  const { run, busy, error } = useAction();
  const path = `/api/v1/nodes/${props.node.id}/session-setup`;
  const done = () => {
    props.onSaved();
    props.onClose();
  };
  return (
    <Dialog title={t("given.title")} onClose={props.onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const definition: Setup = {
            repository_url: repository.trim(),
            default_branch: branch.trim(),
            command: command.trim(),
            env: fromLines(env),
            cache: fromLines(cache),
            database,
            tools: tools.split(/[\s,]+/).filter(Boolean),
          };
          if (await run(() => put(path, definition))) done();
        }}
      >
        <Field label={t("given.repository")} hint={t("given.repositoryHint")}>
          <TextInput value={repository} onChange={setRepository} />
        </Field>
        <Field label={t("given.branch")} hint={t("given.branchHint")}>
          <TextInput value={branch} onChange={setBranch} />
        </Field>
        <Field label={t("given.command")} hint={t("given.commandHint")}>
          <TextInput value={command} onChange={setCommand} />
        </Field>
        <Field label={t("given.env")} hint={t("given.envHint")}>
          <textarea value={env} onChange={(event) => setEnv(event.target.value)} rows={4} spellCheck={false} />
        </Field>
        <Field label={t("given.cache")} hint={t("given.cacheHint")}>
          <textarea value={cache} onChange={(event) => setCache(event.target.value)} rows={2} spellCheck={false} />
        </Field>
        <label>
          <input type="checkbox" checked={database} onChange={(event) => setDatabase(event.target.checked)} /> {t("given.databaseAsk")}
        </label>
        <Field label={t("given.tools")} hint={t("given.toolsHint")}>
          <TextInput value={tools} onChange={setTools} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          {props.own && (
            <Button kind="danger" disabled={busy} onClick={async () => (await run(() => del(path))) && done()}>
              {t("given.remove")}
            </Button>
          )}
          <Button onClick={props.onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("common.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// ── one session, and its terminal ───────────────────────────────────────

export function SessionPage({ id }: { id: string }) {
  const { t } = useI18n();
  const session = usePoll(() => get<Session & SessionExtras>(`/api/v1/sessions/${id}`), [id], 4000);
  const [renaming, setRenaming] = useState(false);
  // What types into the session's terminal, while one is open for writing.
  const typeIn = useRef<((text: string) => void) | null>(null);
  if (!session.data) {
    return (
      <>
        <Loading of={session} />
        <p>
          <Link to="/">{t("session.backHome")}</Link>
        </p>
      </>
    );
  }
  const shown = session.data;
  // Not while it is still starting: there is nothing to attach to yet.
  const mode = shown.state === "starting" ? null : shown.can.attach ? "write" : shown.can.watch ? "watch" : null;
  return (
    <div className="session">
      <div className="actions spread">
        <h1>
          {shown.name} <StateBadge session={shown} />
        </h1>
        <div className="actions wrap">
          {shown.can.hand_over && <HandOver session={shown} state={shown.handover ?? null} onChanged={session.reload} />}
          {shown.mine && <LinkToWork kind="session" id={shown.id} onLinked={session.reload} />}
          {shown.can.configure && <Button onClick={() => setRenaming(true)}>{t("session.settings")}</Button>}
          <SessionActions session={shown} onChanged={session.reload} />
        </div>
      </div>
      <p className="hint">
        <Link to={`/node/${shown.node_id}/sessions`}>{shown.node_name}</Link> · {shown.machine_name}
        {shown.machine_production && (
          <>
            {" "}
            <span className="badge production">{t("tree.production")}</span>
          </>
        )}{" "}
        · {shown.mine ? t("session.mine") : shown.owner.display_name} ·{" "}
        {shown.runtime}
        {shown.branch && shown.ahead !== null && (
          <>
            {" "}
            · <code>{shown.branch}</code> {t("session.ahead", { count: shown.ahead })}
            {shown.dirty ? ` · ${t("session.dirty")}` : ""}
          </>
        )}
        {shown.port_base !== null && shown.port_count !== null && <> · {t("session.ports", { first: shown.port_base, last: shown.port_base + shown.port_count - 1 })}</>}
        {shown.disk_bytes !== null && <> · {bytes(shown.disk_bytes)}</>}
        {!shown.mine && mode === "watch" && <> · {t("session.watching")}</>}
      </p>
      {shown.carries_on && (
        <p className="hint" data-testid="carries-on">
          {t("handover.carriesOn", { name: shown.carries_on.from, session: shown.carries_on.session_name })} <Link to={`/handover/${shown.carries_on.id}`}>{t("handover.whereItStood")}</Link>
        </p>
      )}
      {!shown.can.hand_over && shown.handover && ["sending", "ready", "failed"].includes(shown.handover.state) && (
        <p className="hint">
          <Link to={`/handover/${shown.handover.id}`}>{label(t, "handover.state", shown.handover.state)}</Link>
        </p>
      )}
      {shown.detail && <p className={shown.state === "failed" ? "error" : "hint"}>{shown.detail}</p>}
      {shown.sign_in && <SignIn shown={shown.sign_in} runtime={shown.runtime} typeIn={mode === "write" ? typeIn : null} />}
      {mode ? (
        <TerminalView key={`${shown.id}-${mode}`} session={shown.id} mode={mode} typeIn={typeIn} />
      ) : (
        <section className="card">
          <p className="muted">{terminalAbsent(t, shown)}</p>
        </section>
      )}
      <SessionWork session={shown} onChanged={session.reload} />
      {renaming && <SessionSettings session={shown} onClose={() => setRenaming(false)} onSaved={session.reload} />}
    </div>
  );
}

/** A handover, and — for whoever takes it — the session that carries it on. */
export function TakeHandoverPage({ id }: { id: string }) {
  return <HandoverPage id={id} take={(handover, onClose) => <TakeHandover handover={handover} onClose={onClose} />} />;
}

function TakeHandover({ handover, onClose }: { handover: Handover; onClose: () => void }) {
  const options = useLoad(() => get<Options>(`/api/v1/sessions/options?node=${handover.node.id}`), [handover.node.id]);
  if (!options.data) return <Loading of={options} />;
  return <NewSession node={handover.node} options={options.data} handover={handover} onClose={onClose} onStarted={(session) => navigate(`/session/${session.id}`)} />;
}

function terminalAbsent(t: Translate, session: Session): string {
  if (session.desired === "archived") return t("session.isArchived");
  if (session.desired === "running" && session.state === "starting" && session.machine_online) return t("session.isStarting");
  if (session.desired === "stopped") return t("session.isStopped");
  if (!session.machine_online) return t("session.machineAway");
  return t("session.noTerminal");
}

function SessionSettings({ session, onClose, onSaved }: { session: Session; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const [name, setName] = useState(session.name);
  const [watchable, setWatchable] = useState(session.watchable);
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("session.settings")} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => patch(`/api/v1/sessions/${session.id}`, { name, watchable }))) {
            onSaved();
            onClose();
          }
        }}
      >
        <Field label={t("session.name")}>
          <TextInput value={name} onChange={setName} required />
        </Field>
        <label>
          <input type="checkbox" checked={watchable} onChange={(event) => setWatchable(event.target.checked)} /> {t("session.watchable")}
        </label>
        <p className="hint">{t("session.watchableHint")}</p>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("common.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** The terminal itself: what is typed goes to the session, what the session
 *  prints is shown. With `watch`, it only shows. */
/**
 * A session's runtime waits for its person to sign in to it. The page it
 * tells them to open — read off its screen by the machine, and only ever
 * a page at the runtime's own provider — and what goes with it: a code to
 * enter on that page, or a field for the code the page gives, which is
 * typed into the session's terminal exactly as pasting it there would.
 */
function SignIn({ shown, runtime, typeIn }: { shown: { link: string; code: string }; runtime: string; typeIn: MutableRefObject<((text: string) => void) | null> | null }) {
  const { t } = useI18n();
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(false);
  let host = "";
  try {
    const page = new URL(shown.link);
    if (page.protocol === "https:") host = page.host;
  } catch {
    // Not a link: nothing is offered to open.
  }
  return (
    <section className="card sign-in" data-testid="sign-in">
      <h2>{t("session.signIn.title", { runtime: label(t, "session.runtime", runtime) })}</h2>
      <p>{t("session.signIn.why")}</p>
      {host ? (
        <p>
          <a className="button primary" href={shown.link} target="_blank" rel="noopener noreferrer" data-testid="sign-in-link">
            {t("session.signIn.open", { host })}
          </a>
        </p>
      ) : (
        <p className="muted" data-testid="sign-in-waiting">
          {t("session.signIn.noLink")}
        </p>
      )}
      {host && shown.code && (
        <>
          <p>{t("session.signIn.enter")}</p>
          <div data-testid="sign-in-code">
            <Copyable text={shown.code} />
          </div>
        </>
      )}
      {host && !shown.code && typeIn && (
        <form
          className="actions"
          onSubmit={(event) => {
            event.preventDefault();
            const typed = code.trim();
            if (!typed || !typeIn.current) return;
            typeIn.current(`${typed}\r`);
            setCode("");
            setSent(true);
          }}
        >
          <Field label={t("session.signIn.code")} hint={sent ? t("session.signIn.sent") : t("session.signIn.codeHint")}>
            <TextInput value={code} onChange={setCode} autoComplete="off" />
          </Field>
          <Button kind="primary" type="submit" disabled={!code.trim()}>
            {t("session.signIn.send")}
          </Button>
        </form>
      )}
    </section>
  );
}

function TerminalView({ session, mode, typeIn }: { session: string; mode: "write" | "watch"; typeIn?: MutableRefObject<((text: string) => void) | null> }) {
  const { t } = useI18n();
  const holder = useRef<HTMLDivElement>(null);
  const [closed, setClosed] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  // A terminal that closes before it has shown anything is tried again a
  // few times by itself: the session may be a moment from being there.
  const retries = useRef(0);

  useEffect(() => {
    const element = holder.current;
    if (!element) return;
    setClosed(null);
    const terminal = new XTerm({
      cursorBlink: mode === "write",
      disableStdin: mode !== "write",
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
      fontSize: 13,
      scrollback: 5000,
      theme: { background: "#0f172a", foreground: "#e2e8f0" },
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(element);
    fit.fit();

    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const address = `${scheme}://${window.location.host}/api/v1/sessions/${session}/terminal?mode=${mode}&cols=${terminal.cols}&rows=${terminal.rows}`;
    const socket = new WebSocket(address);
    socket.binaryType = "arraybuffer";
    let reason = "";
    socket.onmessage = (event) => {
      if (typeof event.data === "string") {
        // Not output: the server saying why the terminal ends.
        try {
          const said = JSON.parse(event.data);
          if (said.t === "closed") reason = String(said.reason ?? "");
        } catch {
          // Nothing the console knows what to do with.
        }
      } else {
        retries.current = 0;
        terminal.write(new Uint8Array(event.data));
      }
    };
    let again: ReturnType<typeof setTimeout> | undefined;
    socket.onclose = () => {
      if (retries.current < 3) {
        retries.current += 1;
        again = setTimeout(() => setAttempt((count) => count + 1), 2000);
      } else {
        setClosed(reason || t("terminal.lost"));
      }
    };
    const encoder = new TextEncoder();
    const send = (data: string) => {
      if (mode === "write" && socket.readyState === WebSocket.OPEN) socket.send(encoder.encode(data));
    };
    const typed = terminal.onData(send);
    if (typeIn) typeIn.current = send;
    const resized = terminal.onResize(({ cols, rows }) => {
      if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ t: "resize", cols, rows }));
    });
    const observer = new ResizeObserver(() => fit.fit());
    observer.observe(element);
    if (mode === "write") terminal.focus();
    return () => {
      if (typeIn) typeIn.current = null;
      clearTimeout(again);
      observer.disconnect();
      typed.dispose();
      resized.dispose();
      socket.onclose = null;
      socket.close();
      terminal.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, mode, attempt]);

  return (
    <section className="terminal-frame">
      {mode === "watch" && <p className="terminal-note">{t("terminal.watching")}</p>}
      <div ref={holder} className="terminal-box" data-testid="terminal" />
      {closed !== null && (
        <div className="terminal-closed" role="status">
          <span>{t("terminal.closed", { reason: closed })}</span>
          <Button
            kind="primary"
            onClick={() => {
              retries.current = 0;
              setAttempt((count) => count + 1);
            }}
          >
            {t("terminal.reconnect")}
          </Button>
        </div>
      )}
    </section>
  );
}
