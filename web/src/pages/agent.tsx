// A machine's agent: whether it is there, what it last reported, and
// putting one on the machine.
import { useState } from "react";

import { del, get, post } from "../api";
import { type Translate, label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Loading, TextInput, Time, useAction, usePoll } from "../ui";

export interface Agent {
  id: string;
  node_id: string;
  node_name: string;
  name: string;
  status: "online" | "offline" | "pending" | "revoked";
  version: string | null;
  target: string | null;
  host: { hostname?: string; os_name?: string; os_version?: string; kernel?: string; arch?: string; cpus?: number; containerized?: boolean };
  limits: {
    observe?: boolean;
    modules?: string[];
    updates?: "off" | "auto";
    /** What the machine allows of sessions, when it hosts them. */
    sessions?: { isolation: string; runtimes: { key: string; name: string; machine?: string }[]; database: boolean; secret_backends: string[]; limited: boolean };
    /** What the machine allows of operations, when it takes any. */
    exec?: { capabilities: string[]; ai: string; managers: string[]; programs_listed: boolean };
    /** What the machine allows of people's own browsers, when it runs any. */
    browsers?: { max: number; image: string; memory: number; address: string };
  };
  /** Every AI stopped from the machine itself. */
  local_halt: { reason: string; at: string | null } | null;
  enrolled_at: string | null;
  connected_since: string | null;
  last_seen_at: string | null;
  load: Load | null;
  latest_version: string | null;
  update: { state: string; version: string | null; detail: string | null; changed_at: string | null };
}

interface Load {
  cpu_percent: number;
  load1: number;
  load5: number;
  load15: number;
  memory_total: number;
  memory_available: number;
  uptime_seconds: number;
}

type Found<T> = { state: "ok"; items: T[] } | { state: "unavailable"; reason: string } | { state: "off" };

interface Inventory {
  reported_at: string;
  received_at: string;
  truncated: boolean;
  data: {
    load: Load;
    disks: { mount: string; device: string; filesystem: string; total: number; available: number }[];
    ports: Found<{ protocol: string; address: string; port: number }>;
    containers: Found<{
      id: string;
      name: string;
      image: string;
      state: string;
      status: string;
      project: string | null;
      ports: { protocol: string; host_address: string; host_port: number; container_port: number }[];
    }>;
    units: Found<{ name: string; description: string; load: string; active: string; sub: string }>;
  };
}

interface Program {
  target: string;
  version: string;
  size: number;
  sha256: string;
}

/** What the server says when it has prepared a place for an agent. */
interface Issued {
  code: string;
  expires_at: string;
  server_url: string;
  programs: Program[];
}

interface NodeAgent {
  hosts_agent: boolean;
  production: boolean;
  can_manage: boolean;
  agent: Agent | null;
  inventory: Inventory | null;
}

/** `12.3 GB`: sizes as people say them. */
/** The kinds of AI runtime a machine can keep a copy of for everyone's sessions. */
const KEPT_BY_A_MACHINE = ["claude-code", "codex"];

export function bytes(value: number): string {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size >= 100 || unit === 0 ? size.toFixed(0) : size.toFixed(1)} ${units[unit]}`;
}

function uptime(t: Translate, seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  return days > 0 ? t("agent.uptimeDays", { days, hours }) : t("agent.uptimeHours", { hours, minutes: Math.floor((seconds % 3600) / 60) });
}

export function AgentStatus({ status }: { status: Agent["status"] }) {
  const { t } = useI18n();
  return <span className={`badge agent-${status}`}>{t(`agent.status.${status}`)}</span>;
}

function Meter({ used, total, label }: { used: number; total: number; label: string }) {
  const percent = total > 0 ? Math.min(100, Math.max(0, (used / total) * 100)) : 0;
  return (
    <div className="meter" role="img" aria-label={`${label} ${percent.toFixed(0)}%`}>
      <div className={percent >= 90 ? "fill high" : "fill"} style={{ width: `${percent}%` }} />
      <span>{label}</span>
    </div>
  );
}

/** A list an agent looked for: what it found, or why it found nothing. */
function Source<T>(props: { title: string; found: Found<T>; empty: string; children: (items: T[]) => React.ReactNode }) {
  const { t } = useI18n();
  const { found } = props;
  return (
    <section className="card">
      <h2>
        {props.title}
        {found.state === "ok" && <span className="count">{found.items.length}</span>}
      </h2>
      {found.state === "off" && <p className="muted">{t("agent.sourceOff")}</p>}
      {found.state === "unavailable" && <p className="muted">{t("agent.sourceUnavailable", { reason: found.reason })}</p>}
      {found.state === "ok" && (found.items.length === 0 ? <p className="muted">{props.empty}</p> : props.children(found.items))}
    </section>
  );
}

export function AgentTab({ node, onChanged }: { node: { id: string; name?: string }; onChanged: () => void }) {
  const { t } = useI18n();
  const path = `/api/v1/nodes/${node.id}/agent`;
  const state = usePoll(() => get<NodeAgent>(path), [node.id], 5000);
  const [enrolling, setEnrolling] = useState(false);
  const refresh = useAction();
  if (!state.data) return <Loading of={state} />;
  const { agent, inventory, can_manage: canManage } = state.data;
  const changed = () => {
    state.reload();
    onChanged();
  };
  const present = agent && agent.status !== "revoked";
  return (
    <>
      <section className="card">
        <h2>
          {t("agent.title")} {agent && <AgentStatus status={agent.status} />}
        </h2>
        {!agent && <p>{t("agent.none")}</p>}
        {agent?.status === "pending" && <p>{t("agent.pending")}</p>}
        {agent?.status === "revoked" && <p>{t("agent.revoked")}</p>}
        {agent?.local_halt && (
          <p className="warning" data-testid="local-halt">
            {t("halt.onMachine", { name: agent.name })} {agent.local_halt.reason}
          </p>
        )}
        {agent && agent.status !== "pending" && (
          <dl className="facts">
            <dt>{t("agent.host")}</dt>
            <dd>
              {agent.host.hostname || "—"}
              <span className="muted">
                {" "}
                {[agent.host.os_name, agent.host.os_version].filter(Boolean).join(" ")} · {agent.host.kernel} · {agent.host.arch}
                {agent.host.cpus ? ` · ${t("agent.cpus", { count: agent.host.cpus })}` : ""}
              </span>
            </dd>
            <dt>{t("agent.version")}</dt>
            <dd>
              {agent.version ?? "—"}
              {agent.latest_version && <span className="badge">{t("agent.newer", { version: agent.latest_version })}</span>}
            </dd>
            <dt>{t("agent.lastSeen")}</dt>
            <dd>{agent.status === "online" ? t("agent.now") : <Time at={agent.last_seen_at} />}</dd>
            <dt>{t("agent.allows")}</dt>
            <dd>
              {agent.limits.observe ? t("agent.observeOnly") : t("agent.mayAct")} ·{" "}
              {agent.limits.updates === "auto" ? t("agent.updatesAuto") : t("agent.updatesOff")}
              {agent.host.containerized && ` · ${t("agent.inContainer")}`}
            </dd>
            <dt>{t("agent.sessions")}</dt>
            <dd>
              {!agent.limits.sessions
                ? t("agent.sessionsNone")
                : agent.limits.sessions.isolation === "users"
                  ? t("agent.sessionsUsers", { runtimes: agent.limits.sessions.runtimes.map((runtime) => runtime.name).join(", ") })
                  : t("agent.sessionsShared", { runtimes: agent.limits.sessions.runtimes.map((runtime) => runtime.name).join(", ") })}
              {agent.limits.sessions && (
                <ul className="plain" data-testid="machine-runtimes">
                  {agent.limits.sessions.runtimes
                    .filter((runtime) => KEPT_BY_A_MACHINE.includes(runtime.key))
                    .map((runtime) => (
                      <li key={runtime.key}>
                        {runtime.machine ? (
                          t("agent.runtimeKept", { name: runtime.name, version: runtime.machine })
                        ) : (
                          <>
                            {t("agent.runtimeNotKept", { name: runtime.name })} <code>sudo pt-agent runtime install {runtime.key}</code>
                          </>
                        )}
                      </li>
                    ))}
                </ul>
              )}
            </dd>
            <dt>{t("agent.operations")}</dt>
            <dd>
              {!agent.limits.exec
                ? t("agent.operationsNone")
                : t("agent.operationsAllowed", {
                    capabilities: agent.limits.exec.capabilities.map((key) => label(t, "capability", key)).join(", ") || "—",
                    ai: label(t, "policy", agent.limits.exec.ai),
                  })}
            </dd>
            <dt>{t("agent.browsers")}</dt>
            <dd>
              {!agent.limits.browsers
                ? t("agent.browsersNone")
                : t("agent.browsersAllowed", { max: agent.limits.browsers.max, image: agent.limits.browsers.image })}
            </dd>
          </dl>
        )}
        <ErrorText error={refresh.error} />
        <div className="actions">
          {agent?.status === "online" && (
            <Button
              disabled={refresh.busy}
              onClick={async () => {
                await refresh.run(() => post(`/api/v1/agents/${agent.id}/refresh`));
                setTimeout(state.reload, 1500);
              }}
            >
              {t("agent.refresh")}
            </Button>
          )}
          {canManage && present && agent.status !== "pending" && (
            <ConfirmButton
              title={t("agent.revoke")}
              message={t("agent.revokeAsk", { name: agent.name })}
              confirmLabel={t("agent.revoke")}
              kind="danger"
              action={async () => {
                await del(`/api/v1/agents/${agent.id}`);
                changed();
              }}
            >
              {t("agent.revoke")}
            </ConfirmButton>
          )}
          {canManage && <Button onClick={() => setEnrolling(true)}>{present && agent.status !== "pending" ? t("agent.replace") : t("agent.add")}</Button>}
        </div>
      </section>
      {enrolling && (
        <Enroll
          node={node}
          replacing={Boolean(present && agent.status !== "pending")}
          production={state.data.production}
          onClose={() => {
            setEnrolling(false);
            changed();
          }}
        />
      )}

      {agent && inventory && agent.status !== "revoked" && (
        <>
          <section className="card">
            <h2>{t("agent.load")}</h2>
            <p className="hint">
              {t("agent.reported")} <Time at={inventory.received_at} />
              {inventory.truncated && ` · ${t("agent.truncated")}`}
            </p>
            <LoadFacts load={agent.load ?? inventory.data.load} />
            {inventory.data.disks.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>{t("agent.mount")}</th>
                    <th>{t("agent.filesystem")}</th>
                    <th>{t("agent.used")}</th>
                  </tr>
                </thead>
                <tbody>
                  {inventory.data.disks.map((disk) => (
                    <tr key={disk.mount}>
                      <td>{disk.mount}</td>
                      <td className="muted">
                        {disk.device} · {disk.filesystem}
                      </td>
                      <td>
                        <Meter
                          used={disk.total - disk.available}
                          total={disk.total}
                          label={t("agent.ofTotal", { used: bytes(disk.total - disk.available), total: bytes(disk.total) })}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <Source title={t("agent.containers")} found={inventory.data.containers} empty={t("agent.noContainers")}>
            {(items) => (
              <table>
                <thead>
                  <tr>
                    <th>{t("agent.container")}</th>
                    <th>{t("agent.image")}</th>
                    <th>{t("agent.state")}</th>
                    <th>{t("agent.published")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((container) => (
                    <tr key={container.id}>
                      <td>
                        {container.name}
                        {container.project && <span className="muted"> · {container.project}</span>}
                      </td>
                      <td className="muted">{container.image}</td>
                      <td>
                        <span className={`badge run-${container.state}`}>{container.state}</span> <span className="muted">{container.status}</span>
                      </td>
                      <td>{[...new Set(container.ports.map((port) => `${port.host_port}→${port.container_port}/${port.protocol}`))].join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Source>

          <Source title={t("agent.units")} found={inventory.data.units} empty={t("agent.noUnits")}>
            {(items) => {
              const running = items.filter((unit) => unit.active === "active" || unit.active === "failed");
              const rest = items.length - running.length;
              return (
                <>
                  <table>
                    <thead>
                      <tr>
                        <th>{t("agent.unit")}</th>
                        <th>{t("agent.state")}</th>
                        <th>{t("agent.description")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {running.map((unit) => (
                        <tr key={unit.name}>
                          <td>{unit.name}</td>
                          <td>
                            <span className={`badge run-${unit.active}`}>{unit.active}</span> <span className="muted">{unit.sub}</span>
                          </td>
                          <td className="muted">{unit.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {rest > 0 && <p className="muted">{t("agent.unitsNotRunning", { count: rest })}</p>}
                </>
              );
            }}
          </Source>

          <Source title={t("agent.ports")} found={inventory.data.ports} empty={t("agent.noPorts")}>
            {(items) => (
              <ul className="chips">
                {items.map((port) => (
                  <li key={`${port.protocol}-${port.address}-${port.port}`}>
                    <strong>{port.port}</strong>/{port.protocol} <span className="muted">{port.address}</span>
                  </li>
                ))}
              </ul>
            )}
          </Source>
        </>
      )}
    </>
  );
}

function LoadFacts({ load }: { load: Load }) {
  const { t } = useI18n();
  const used = load.memory_total - load.memory_available;
  return (
    <dl className="facts">
      <dt>{t("agent.cpu")}</dt>
      <dd>
        <Meter used={load.cpu_percent} total={100} label={`${load.cpu_percent.toFixed(0)}%`} />
      </dd>
      <dt>{t("agent.memory")}</dt>
      <dd>
        <Meter used={used} total={load.memory_total} label={t("agent.ofTotal", { used: bytes(used), total: bytes(load.memory_total) })} />
      </dd>
      <dt>{t("agent.loadAverage")}</dt>
      <dd>
        {load.load1.toFixed(2)} · {load.load5.toFixed(2)} · {load.load15.toFixed(2)}
      </dd>
      <dt>{t("agent.uptime")}</dt>
      <dd>{uptime(t, load.uptime_seconds)}</dd>
    </dl>
  );
}

/** Preparing a place for an agent: the code, shown once, and what to run on the machine. */
function Enroll({ node, replacing, production, onClose }: { node: { id: string; name?: string }; replacing: boolean; production: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const [name, setName] = useState(node.name ?? "");
  const [updates, setUpdates] = useState(false);
  const [sessions, setSessions] = useState(false);
  const [operations, setOperations] = useState(false);
  const [containers, setContainers] = useState(false);
  const [issued, setIssued] = useState<Issued | null>(null);
  const { run, busy, error } = useAction();
  if (!issued) {
    return (
      <Dialog title={replacing ? t("agent.replace") : t("agent.add")} onClose={onClose}>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            await run(async () => {
              const answer = await post<Issued>(`/api/v1/nodes/${node.id}/agent`, { name });
              setIssued(answer);
            });
          }}
        >
          <p>{replacing ? t("agent.replaceIntro") : t("agent.addIntro")}</p>
          <Field label={t("agent.name")} hint={t("agent.nameHint")}>
            <TextInput value={name} onChange={setName} required autoFocus />
          </Field>
          <ErrorText error={error} />
          <div className="actions">
            <Button onClick={onClose}>{t("common.cancel")}</Button>
            <Button type="submit" kind="primary" disabled={busy}>
              {t("agent.issue")}
            </Button>
          </div>
        </form>
      </Dialog>
    );
  }
  const options = `${updates ? " --updates auto" : ""}${containers ? " --containers" : ""}${sessions ? " --sessions" : ""}${operations ? " --exec" : ""}`;
  const install = `sudo ./pt-agent install --server ${issued.server_url} --code ${issued.code}${options}`;
  // The machine says what kind it is: whoever copies this cannot fetch the
  // program for another kind, and the checksum is the one for what was fetched.
  const sums = issued.programs.map((candidate) => `${candidate.target}) sum=${candidate.sha256} ;;`).join(" ");
  const commands =
    issued.programs.length > 0
      ? [
          "kind=$(uname -m)-linux",
          `case $kind in ${sums} *) sum="no agent program for $kind" ;; esac`,
          `curl -fsSLo pt-agent ${issued.server_url}/agent/v1/programs/$kind`,
          'echo "$sum  pt-agent" | sha256sum -c -',
          "chmod +x pt-agent",
          install,
        ].join("\n")
      : install;
  return (
    <Dialog title={t("agent.issuedTitle")} onClose={onClose} wide>
      <p>
        {t("agent.issuedIntro")} <Time at={issued.expires_at} />
      </p>
      <Copyable text={issued.code} />
      <h3>{t("agent.onTheMachine")}</h3>
      {issued.programs.length === 0 && <p className="muted">{t("agent.noProgram")}</p>}
      <label className="check">
        <input type="checkbox" checked={updates} onChange={(event) => setUpdates(event.target.checked)} /> {t("agent.optionUpdates")}
      </label>
      <label className="check">
        <input type="checkbox" checked={containers} onChange={(event) => setContainers(event.target.checked)} /> {t("agent.optionContainers")}
      </label>
      <label className="check">
        <input type="checkbox" checked={sessions} onChange={(event) => setSessions(event.target.checked)} /> {t("agent.optionSessions")}
      </label>
      {sessions && production && <p className="warning">{t("agent.sessionsOnProduction")}</p>}
      <label className="check">
        <input type="checkbox" checked={operations} onChange={(event) => setOperations(event.target.checked)} /> {t("agent.optionOperations")}
      </label>
      <Copyable text={commands} />
      <p className="hint">{t("agent.installHint")}</p>
      <div className="actions">
        <Button kind="primary" onClick={onClose}>
          {t("common.close")}
        </Button>
      </div>
    </Dialog>
  );
}
