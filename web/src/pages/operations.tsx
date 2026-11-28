// Operations: what is done on machines through PilotTree — asked for by
// a person here, or by a session's AI — the queue of those that wait for
// a person, the rules about commands, the emergency stop, and deployments.
import { type ReactNode, useState } from "react";

import { del, get, patch, post, put } from "../api";
import { label, useI18n } from "../i18n";
import { DeployGroups, DeployWindows } from "./deploys";
import { ModuleOperations } from "./extensions";
import {
  Button,
  ConfirmButton,
  Dialog,
  EffectBadge,
  ErrorText,
  Field,
  Link,
  Loading,
  Select,
  TextInput,
  Time,
  useAction,
  useLoad,
  usePoll,
} from "../ui";

export interface Operation {
  id: string;
  node_id: string;
  node_name: string;
  capability: string;
  kind: string;
  summary: string;
  action: {
    kind: string;
    argv?: string[];
    cwd?: string;
    path?: string;
    text?: string | null;
    bytes?: number;
    fingerprint?: string;
    manager?: string;
    name?: string;
    verb?: string;
    lines?: number;
    secrets?: string[];
    timeout_seconds?: number;
    stdin?: string;
    env?: Record<string, string>;
    params?: Record<string, unknown>;
  };
  by: { ai: boolean; account_id: string; name: string; session_id: string | null; session_name: string | null };
  mine: boolean;
  via: string;
  purpose: string;
  risk: string[];
  decision: string;
  state: string;
  expires_at: string | null;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string;
  standing: boolean;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  outcome: string | null;
  code: string;
  reason: string;
  exit_code: number | null;
  refused_by: "machine" | "server" | null;
  truncated: boolean;
  output_expired_at?: string | null;
  deployment_id: string | null;
  step: string | null;
  can: { decide: boolean; cancel: boolean };
  output?: { stdout: string; stderr: string; content: string | null } | null;
  before?: { id: string; summary: string; capability: string; state: string; exit_code: number | null; node_name: string; created_at: string }[];
  work_items?: { id: string; title: string }[];
}

const OPEN = ["waiting", "accepted", "sent", "running"];

export function OpState({ op }: { op: Pick<Operation, "state" | "exit_code"> }) {
  const { t } = useI18n();
  const failed = op.state === "done" && op.exit_code !== null && op.exit_code !== 0;
  const tone = failed || ["failed", "refused", "denied", "lost", "expired"].includes(op.state) ? "failed" : op.state === "waiting" ? "waiting_approval" : OPEN.includes(op.state) ? "starting" : "running";
  return (
    <span className={`badge session-${tone}`}>
      {label(t, "op.state", op.state)}
      {op.state === "done" && op.exit_code !== null ? ` · ${op.exit_code}` : ""}
    </span>
  );
}

/** The tags that say more may happen than the first line shows. */
const LOOK_TWICE = ["production", "shell", "stdin", "downloads", "obscured"];

function Risk({ tags }: { tags: string[] }) {
  const { t } = useI18n();
  return (
    <>
      {tags.map((tag) => (
        <span key={tag} className={`badge ${LOOK_TWICE.includes(tag) ? "production" : ""}`}>
          {label(t, "risk", tag)}
        </span>
      ))}
    </>
  );
}

function Who({ op }: { op: Operation }) {
  const { t } = useI18n();
  if (!op.by.ai) return <>{op.by.name}</>;
  return (
    <>
      {t("op.aiOf", { name: op.by.name })}
      {op.by.session_id && (
        <>
          {" · "}
          <Link to={`/session/${op.by.session_id}`}>{op.by.session_name ?? t("op.session")}</Link>
        </>
      )}
    </>
  );
}

/** Exactly what is to be done: every argument on its own, the path, the content. */
function What({ op }: { op: Operation }) {
  const { t } = useI18n();
  const { action } = op;
  if (action.kind === "exec") {
    return (
      <>
        <ol className="argv" aria-label={t("op.arguments")}>
          {(action.argv ?? []).map((arg, index) => (
            <li key={index}>
              <code>{arg === "" ? " " : arg}</code>
            </li>
          ))}
        </ol>
        <p className="hint">
          {action.cwd ? t("op.inDirectory", { cwd: action.cwd }) : ""} {t("op.givenSeconds", { seconds: action.timeout_seconds ?? 0 })}
          {action.secrets && action.secrets.length > 0 ? ` ${t("op.withSecrets", { names: action.secrets.join(", ") })}` : ""}
        </p>
        {action.env && Object.keys(action.env).length > 0 && (
          <>
            <p className="hint">{t("op.withEnv")}</p>
            <pre className="output" data-testid="op-env">
              {Object.entries(action.env)
                .map(([name, value]) => `${name}=${value}`)
                .join("\n")}
            </pre>
          </>
        )}
        {action.stdin ? (
          <>
            <p className="hint">{t("op.withStdin")}</p>
            <pre className="output" data-testid="op-stdin">
              {action.stdin}
            </pre>
          </>
        ) : null}
      </>
    );
  }
  if (action.kind === "write_file") {
    return (
      <>
        <p>
          <code>{action.path}</code> <span className="muted">{t("op.bytes", { count: action.bytes ?? 0 })}</span>
        </p>
        {action.text !== null && action.text !== undefined ? <pre className="output">{action.text}</pre> : <p className="muted">{t("op.notText")}</p>}
      </>
    );
  }
  return (
    <>
      <p>
        <code>{op.summary}</code>
      </p>
      {action.kind === "extension" && action.params && Object.keys(action.params).length > 0 && (
        <>
          <p className="hint">{t("op.withParams")}</p>
          <pre className="output" data-testid="op-params">
            {JSON.stringify(action.params, null, 2)}
          </pre>
        </>
      )}
    </>
  );
}

function Output({ op }: { op: Operation }) {
  const { t } = useI18n();
  if (op.output === undefined) return null;
  if (op.output === null) return <p className="muted">{t("op.outputHidden")}</p>;
  const { stdout, stderr, content } = op.output;
  let file: string | null = null;
  if (content !== null && content !== undefined) {
    try {
      file = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(content), (c) => c.charCodeAt(0)));
    } catch {
      file = null;
    }
  }
  return (
    <>
      {content !== null && content !== undefined && (file !== null ? <pre className="output">{file}</pre> : <p className="muted">{t("op.notText")}</p>)}
      {stdout && <pre className="output">{stdout}</pre>}
      {stderr && (
        <>
          <h4>{t("op.stderr")}</h4>
          <pre className="output">{stderr}</pre>
        </>
      )}
      {op.truncated && <p className="hint">{t("op.truncated")}</p>}
      {op.output_expired_at && (
        <p className="hint">
          {t("op.outputExpired")} <Time at={op.output_expired_at} />
        </p>
      )}
      {!stdout && !stderr && content == null && !OPEN.includes(op.state) && <p className="muted">{t("op.noOutput")}</p>}
    </>
  );
}

// ── the queue ───────────────────────────────────────────────────────────

interface Approvals {
  waiting: Operation[];
  standing: { id: string; session_id: string; session_name: string; node_id: string; node_name: string; capability: string; granted_by: string; expires_at: string }[];
}

/** One request that waits, with what whoever decides needs to see. */
function Request({ op, onChanged }: { op: Operation; onChanged: () => void }) {
  const { t } = useI18n();
  const [note, setNote] = useState("");
  const { run, busy, error } = useAction();
  const decide = (verb: "approve" | "deny", body: Record<string, unknown>) =>
    run(() => post(`/api/v1/operations/${op.id}/${verb}`, { note, ...body }).then(onChanged));
  return (
    <section className="card request" data-testid="request">
      <div className="actions spread wrap">
        <h2>
          <Link to={`/node/${op.node_id}/operations`}>{op.node_name}</Link> <span className="node-type">{label(t, "capability", op.capability)}</span>
        </h2>
        <div className="actions wrap">
          <Risk tags={op.risk} />
        </div>
      </div>
      <p>
        <Who op={op} /> · <Time at={op.created_at} />
      </p>
      {op.purpose && <p className="purpose">{op.purpose}</p>}
      <What op={op} />
      {op.reason && <p className="hint">{t("approval.why", { why: op.reason })}</p>}
      {op.work_items && op.work_items.length > 0 && (
        <p className="hint">
          {t("approval.workItem")}{" "}
          {op.work_items.map((item) => (
            <Link key={item.id} to={`/work/${item.id}`}>
              {item.title}
            </Link>
          ))}
        </p>
      )}
      {op.before && op.before.length > 0 && (
        <details>
          <summary>{t("approval.before", { count: op.before.length })}</summary>
          <ul className="plain">
            {op.before.map((step) => (
              <li key={step.id}>
                <OpState op={step} /> <code>{step.summary}</code> <span className="muted">{step.node_name}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {op.expires_at && (
        <p className="hint">
          {t("approval.lapses")} <Time at={op.expires_at} />
        </p>
      )}
      {op.can.decide ? (
        <>
          <Field label={t("approval.note")}>
            <TextInput value={note} onChange={setNote} />
          </Field>
          <ErrorText error={error} />
          <div className="actions wrap">
            <Button kind="primary" disabled={busy} onClick={() => decide("approve", {})}>
              {t("approval.approve")}
            </Button>
            {op.by.ai && op.by.session_id && !op.deployment_id && (
              <Button disabled={busy} onClick={() => decide("approve", { rest_of_session: true })} title={t("approval.restHint")}>
                {t("approval.approveRest")}
              </Button>
            )}
            <Button kind="danger" disabled={busy} onClick={() => decide("deny", {})}>
              {t("approval.deny")}
            </Button>
          </div>
        </>
      ) : (
        <>
          <p className="muted">{op.mine ? t("approval.waitsForOther") : t("approval.notYours")}</p>
          <ErrorText error={error} />
          {op.can.cancel && (
            <div className="actions">
              <Button disabled={busy} onClick={() => run(() => post(`/api/v1/operations/${op.id}/cancel`).then(onChanged))}>
                {t("op.withdraw")}
              </Button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function ApprovalsPage() {
  const { t } = useI18n();
  const queue = usePoll(() => get<Approvals>("/api/v1/approvals"), [], 4000);
  if (!queue.data) return <Loading of={queue} />;
  const { waiting, standing } = queue.data;
  const mine = waiting.filter((op) => op.can.decide);
  const others = waiting.filter((op) => !op.can.decide);
  return (
    <div className="narrow">
      <h1>{t("approval.title")}</h1>
      <p>
        <Link to="/batches">{t("batch.link")}</Link>
      </p>
      {mine.length === 0 && <p className="muted">{t("approval.none")}</p>}
      {mine.map((op) => (
        <Request key={op.id} op={op} onChanged={queue.reload} />
      ))}
      {others.length > 0 && (
        <>
          <h2>{t("approval.mine")}</h2>
          {others.map((op) => (
            <Request key={op.id} op={op} onChanged={queue.reload} />
          ))}
        </>
      )}
      {standing.length > 0 && (
        <section className="card">
          <h2>{t("approval.standing")}</h2>
          <p className="hint">{t("approval.standingIntro")}</p>
          <ul className="plain">
            {standing.map((given) => (
              <li key={given.id} className="actions spread wrap">
                <span>
                  <Link to={`/session/${given.session_id}`}>{given.session_name}</Link> · {label(t, "capability", given.capability)} ·{" "}
                  <Link to={`/node/${given.node_id}/operations`}>{given.node_name}</Link>{" "}
                  <span className="muted">
                    {t("approval.standingBy", { name: given.granted_by })} <Time at={given.expires_at} />
                  </span>
                </span>
                <Button onClick={() => del(`/api/v1/approvals/standing/${given.id}`).then(queue.reload)}>{t("approval.standingEnd")}</Button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

// ── one operation ───────────────────────────────────────────────────────

export function OperationPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<{ operation: Operation }>(`/api/v1/operations/${id}`), [id], 3000);
  const { run, busy, error } = useAction();
  if (!loaded.data) return <Loading of={loaded} />;
  const op = loaded.data.operation;
  return (
    <div className="narrow">
      <h1>
        {label(t, "op.kind", op.kind)} <OpState op={op} />
      </h1>
      <p className="hint">
        <Link to={`/node/${op.node_id}/operations`}>{op.node_name}</Link> · <Who op={op} /> · <Time at={op.created_at} /> · {label(t, "capability", op.capability)}{" "}
        <Risk tags={op.risk} />
      </p>
      {op.purpose && <p className="purpose">{op.purpose}</p>}
      <section className="card">
        <h2>{t("op.what")}</h2>
        <What op={op} />
        {op.state === "waiting" && op.reason && <p className="hint">{t("approval.why", { why: op.reason })}</p>}
        {op.decided_by && (
          <p className="hint">
            {op.state === "denied" ? t("op.deniedBy", { name: op.decided_by }) : op.standing ? t("op.approvedStanding", { name: op.decided_by }) : t("op.approvedBy", { name: op.decided_by })}
            {op.decision_note ? ` — ${op.decision_note}` : ""}
          </p>
        )}
        {!OPEN.includes(op.state) && op.state !== "done" && op.reason && (
          <p className="error">
            {op.refused_by === "machine" ? `${t("op.refusedByMachine")} ` : op.refused_by === "server" ? `${t("op.refusedByServer")} ` : ""}
            {op.reason}
          </p>
        )}
        <ErrorText error={error} />
        <div className="actions wrap">
          {op.state === "waiting" && <Link to="/approvals">{t("approval.title")}</Link>}
          {op.can.cancel && (
            <Button disabled={busy} onClick={() => run(() => post(`/api/v1/operations/${op.id}/cancel`).then(loaded.reload))}>
              {op.state === "waiting" ? t("op.withdraw") : t("op.stop")}
            </Button>
          )}
        </div>
      </section>
      {(op.output !== undefined || !OPEN.includes(op.state)) && (
        <section className="card">
          <h2>{t("op.output")}</h2>
          <Output op={op} />
        </section>
      )}
    </div>
  );
}

// ── a node: what can be done on it ──────────────────────────────────────

interface Operating {
  machine: { agent_id: string; name: string; node_id: string; online: boolean; exec: { capabilities: string[]; ai: string; managers: string[]; programs_listed: boolean } | null; local_halt: boolean } | null;
  service: { manager: string; name: string } | null;
  production: boolean;
  may: Record<string, { me: string; my_ai: string }>;
  halt: { node_id: string; node_name: string; reason: string; set_by: string | null; set_at: string } | null;
  can: { stop: boolean; lift: boolean; rules: boolean; define: boolean };
}

/** A command as a list of arguments: one a line, never a line for a shell. */
function lines(text: string): string[] {
  return text.split("\n").filter((line, index, all) => line !== "" || index < all.length - 1);
}

function StopDialog({ node, name, onClose, onDone }: { node: string; name: string; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const [reason, setReason] = useState("");
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("halt.stopTitle", { name })} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => post(`/api/v1/nodes/${node}/halt`, { reason }))) {
            onDone();
            onClose();
          }
        }}
      >
        <p>{t("halt.stopAsk", { name })}</p>
        <Field label={t("halt.reason")}>
          <TextInput value={reason} onChange={setReason} autoFocus />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="danger" disabled={busy}>
            {t("halt.stop")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function AskForm({ node, operating, onAsked }: { node: { id: string }; operating: Operating; onAsked: (op: Operation) => void }) {
  const { t } = useI18n();
  const kinds = [
    { value: "exec", capability: "exec" },
    { value: "read_file", capability: "read" },
    { value: "write_file", capability: "write" },
    ...(operating.service
      ? [
          { value: "logs", capability: "read" },
          { value: "service", capability: "service.control" },
        ]
      : []),
  ].filter((kind) => operating.may[kind.capability]?.me !== "deny");
  const [kind, setKind] = useState(kinds[0]?.value ?? "exec");
  const [command, setCommand] = useState("");
  const [path, setPath] = useState("");
  const [content, setContent] = useState("");
  const [verb, setVerb] = useState("restart");
  const [purpose, setPurpose] = useState("");
  const { run, busy, error } = useAction();
  if (kinds.length === 0) return <p className="muted">{t("op.mayNothing")}</p>;
  const capability = kinds.find((candidate) => candidate.value === kind)?.capability ?? "exec";
  const waits = operating.may[capability]?.me === "approval";
  const body = () =>
    kind === "exec"
      ? { kind, argv: lines(command), purpose }
      : kind === "read_file"
        ? { kind, path, purpose }
        : kind === "write_file"
          ? { kind, path, content, purpose }
          : kind === "service"
            ? { kind, verb, purpose }
            : { kind, purpose };
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault();
        await run(async () => onAsked((await post<{ operation: Operation }>(`/api/v1/nodes/${node.id}/operations`, body())).operation));
      }}
    >
      <Field label={t("op.kindLabel")}>
        <Select value={kind} onChange={setKind} options={kinds.map((candidate) => ({ value: candidate.value, label: label(t, "op.kind", candidate.value) }))} />
      </Field>
      {kind === "exec" && (
        <Field label={t("op.command")} hint={t("op.commandHint")}>
          <textarea value={command} onChange={(event) => setCommand(event.target.value)} rows={4} spellCheck={false} required data-testid="command" />
        </Field>
      )}
      {(kind === "read_file" || kind === "write_file") && (
        <Field label={t("op.path")}>
          <TextInput value={path} onChange={setPath} required placeholder="/var/log/…" />
        </Field>
      )}
      {kind === "write_file" && (
        <Field label={t("op.content")} hint={t("op.contentHint")}>
          <textarea value={content} onChange={(event) => setContent(event.target.value)} rows={8} spellCheck={false} />
        </Field>
      )}
      {kind === "service" && (
        <Field label={t("op.verb")}>
          <Select value={verb} onChange={setVerb} options={["restart", "start", "stop"].map((value) => ({ value, label: t(`op.verb.${value}`) }))} />
        </Field>
      )}
      <Field label={t("op.purpose")} hint={waits ? t("op.purposeWaits") : undefined}>
        <TextInput value={purpose} onChange={setPurpose} />
      </Field>
      <ErrorText error={error} />
      <div className="actions">
        <Button type="submit" kind="primary" disabled={busy}>
          {waits ? t("op.askApproval") : t("op.run")}
        </Button>
      </div>
    </form>
  );
}

interface Rule {
  id: string;
  pattern: string;
  effect: string;
  note: string;
  node_id: string;
  node_name: string;
  inherited: boolean;
}

function Rules({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const rules = useLoad(() => get<{ rules: Rule[]; can_manage: boolean }>(`/api/v1/nodes/${node.id}/command-rules`), [node.id]);
  const [pattern, setPattern] = useState("");
  const [effect, setEffect] = useState("allow");
  const [note, setNote] = useState("");
  const { run, busy, error } = useAction();
  if (!rules.data) return <Loading of={rules} />;
  return (
    <section className="card">
      <h2>{t("rule.title")}</h2>
      <p className="hint">{t("rule.intro")}</p>
      {rules.data.rules.length === 0 ? (
        <p className="muted">{t("rule.none")}</p>
      ) : (
        <table>
          <tbody>
            {rules.data.rules.map((rule) => (
              <tr key={rule.id}>
                <td>
                  <code>{rule.pattern}</code>
                  {rule.note && <div className="hint">{rule.note}</div>}
                </td>
                <td>
                  <EffectBadge effect={rule.effect} />
                </td>
                <td>{rule.inherited ? <Link to={`/node/${rule.node_id}/operations`}>{rule.node_name}</Link> : t("secret.here")}</td>
                <td>
                  {rules.data?.can_manage && !rule.inherited && (
                    <ConfirmButton
                      kind="danger"
                      title={t("rule.remove")}
                      message={t("rule.removeAsk", { pattern: rule.pattern })}
                      confirmLabel={t("common.remove")}
                      action={() => del(`/api/v1/command-rules/${rule.id}`).then(rules.reload)}
                    >
                      {t("common.remove")}
                    </ConfirmButton>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rules.data.can_manage && (
        <form
          className="inline-form"
          onSubmit={async (event) => {
            event.preventDefault();
            if (await run(() => post(`/api/v1/nodes/${node.id}/command-rules`, { pattern, effect, note }))) {
              setPattern("");
              setNote("");
              rules.reload();
            }
          }}
        >
          <Field label={t("rule.pattern")} hint={t("rule.patternHint")}>
            <TextInput value={pattern} onChange={setPattern} required placeholder="docker logs **" />
          </Field>
          <Field label={t("rule.effect")}>
            <Select
              value={effect}
              onChange={setEffect}
              options={[
                { value: "allow", label: t("rule.effectAllow") },
                { value: "approval", label: t("rule.effectApproval") },
                { value: "deny", label: t("rule.effectDeny") },
              ]}
            />
          </Field>
          <Field label={t("rule.note")}>
            <TextInput value={note} onChange={setNote} />
          </Field>
          <ErrorText error={error} />
          <div className="actions">
            <Button type="submit" disabled={busy}>
              {t("rule.add")}
            </Button>
          </div>
        </form>
      )}
    </section>
  );
}

/** Which service a node is on its machine: what "restart" and "logs" mean for it. */
function ServiceBinding({ node, operating, onSaved }: { node: { id: string }; operating: Operating; onSaved: () => void }) {
  const { t } = useI18n();
  const managers = operating.machine?.exec?.managers ?? [];
  const [manager, setManager] = useState(operating.service?.manager ?? managers[0] ?? "systemd");
  const [name, setName] = useState(operating.service?.name ?? "");
  const { run, busy, error } = useAction();
  const options = [...new Set([...managers, manager])].map((value) => ({ value, label: value }));
  return (
    <form
      className="inline-form"
      onSubmit={async (event) => {
        event.preventDefault();
        const current = await get<{ attrs: Record<string, unknown> }>(`/api/v1/nodes/${node.id}`);
        const attrs = { ...current.attrs, service: name ? { manager, name } : undefined };
        if (await run(() => patch(`/api/v1/nodes/${node.id}`, { attrs }))) onSaved();
      }}
    >
      <Field label={t("op.serviceManager")}>
        <Select value={manager} onChange={setManager} options={options} />
      </Field>
      <Field label={t("op.serviceName")} hint={t("op.serviceHint")}>
        <TextInput value={name} onChange={setName} placeholder="nginx.service" />
      </Field>
      <ErrorText error={error} />
      <div className="actions">
        <Button type="submit" disabled={busy}>
          {t("common.save")}
        </Button>
      </div>
    </form>
  );
}

export function OperationsTab({ node }: { node: { id: string; name?: string } }) {
  const { t } = useI18n();
  const operating = usePoll(() => get<Operating>(`/api/v1/nodes/${node.id}/operating`), [node.id], 5000);
  const history = usePoll(() => get<{ operations: Operation[] }>(`/api/v1/operations?node=${node.id}&limit=30`), [node.id], 3000);
  const [stopping, setStopping] = useState(false);
  const lift = useAction();
  if (!operating.data) return <Loading of={operating} />;
  const { machine, halt, may, can } = operating.data;
  const capabilities = Object.keys(may);
  const reload = () => {
    operating.reload();
    history.reload();
  };
  return (
    <>
      {halt && (
        <section className="card attention" data-testid="halted">
          <h2>{t("halt.inForce", { name: halt.node_name })}</h2>
          <p>
            {halt.reason || t("halt.noReason")}{" "}
            <span className="muted">
              {halt.set_by ?? ""} <Time at={halt.set_at} />
            </span>
          </p>
          <ErrorText error={lift.error} />
          {can.lift && (
            <div className="actions">
              <Button disabled={lift.busy} onClick={() => lift.run(() => del(`/api/v1/nodes/${halt.node_id}/halt`).then(reload))}>
                {t("halt.lift")}
              </Button>
            </div>
          )}
        </section>
      )}
      <section className="card">
        <div className="actions spread wrap">
          <h2>{t("op.machine")}</h2>
          {can.stop && !halt && (
            <Button kind="danger" onClick={() => setStopping(true)}>
              {t("halt.stopHere")}
            </Button>
          )}
        </div>
        {!machine ? (
          <p className="muted">{t("op.noMachine")}</p>
        ) : (
          <>
            <p>
              <Link to={`/node/${machine.node_id}/machine`}>{machine.name}</Link>{" "}
              {!machine.online && <span className="badge session-failed">{t("agent.status.offline")}</span>}{" "}
              {operating.data.production && <span className="badge production">{t("tree.production")}</span>}
            </p>
            {machine.local_halt && <p className="warning">{t("halt.onMachine", { name: machine.name })}</p>}
            {!machine.exec ? (
              <p className="muted">{t("op.machineOff")}</p>
            ) : (
              <p className="hint">
                {t("op.machineAllows", { capabilities: machine.exec.capabilities.map((key) => label(t, "capability", key)).join(", ") || "—", ai: label(t, "policy", machine.exec.ai) })}
                {machine.exec.programs_listed ? ` ${t("op.machinePrograms")}` : ""}
              </p>
            )}
          </>
        )}
        <table className="compact">
          <thead>
            <tr>
              <th />
              {capabilities.map((key) => (
                <th key={key}>{label(t, "capability", key)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            <tr>
              <th>{t("op.me")}</th>
              {capabilities.map((key) => (
                <td key={key}>
                  <EffectBadge effect={may[key]?.me ?? "deny"} />
                </td>
              ))}
            </tr>
            <tr>
              <th>{t("op.myAi")}</th>
              {capabilities.map((key) => (
                <td key={key}>
                  <EffectBadge effect={may[key]?.my_ai ?? "deny"} />
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </section>
      {machine?.exec && (
        <section className="card">
          <h2>{t("op.ask")}</h2>
          <AskForm node={node} operating={operating.data} onAsked={reload} />
          {can.define && (
            <details>
              <summary>{t("op.serviceTitle")}</summary>
              <ServiceBinding node={node} operating={operating.data} onSaved={reload} />
            </details>
          )}
        </section>
      )}
      <ModuleOperations node={node} onAsked={reload} />
      <section className="card">
        <h2>{t("op.history")}</h2>
        {!history.data ? (
          <Loading of={history} />
        ) : history.data.operations.length === 0 ? (
          <p className="muted">{t("op.none")}</p>
        ) : (
          <table>
            <tbody>
              {history.data.operations.map((op) => (
                <tr key={op.id} data-testid="operation">
                  <td>
                    <OpState op={op} />
                  </td>
                  <td>
                    <Link to={`/operation/${op.id}`}>
                      <code>{op.summary}</code>
                    </Link>
                    {op.node_id !== node.id && <div className="hint">{op.node_name}</div>}
                  </td>
                  <td>
                    <Who op={op} />
                  </td>
                  <td>
                    <Time at={op.created_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <Rules node={node} />
      {stopping && <StopDialog node={node.id} name={node.name ?? ""} onClose={() => setStopping(false)} onDone={reload} />}
    </>
  );
}

// ── the stop, where it is always in reach ───────────────────────────────

interface Halts {
  halts: { id: string; node_id: string; node_name: string; reason: string; set_by: string | null; set_at: string; can_lift: boolean }[];
  machines: { agent_id: string; node_id: string; name: string; reason: string; at: string | null }[];
}

/** In the header of every page: any stop in force, and the cord for the whole project. */
export function StopBar({ root, rootName }: { root: string | null; rootName: string }) {
  const { t } = useI18n();
  const halts = usePoll(() => get<Halts>("/api/v1/halts"), [], 5000);
  const [stopping, setStopping] = useState(false);
  const stops = halts.data?.halts ?? [];
  const machines = halts.data?.machines ?? [];
  const whole = stops.some((stop) => stop.node_id === root);
  return (
    <>
      {(stops.length > 0 || machines.length > 0) && (
        <div className="stopbar" role="status" data-testid="stopbar">
          {stops.map((stop) => (
            <span key={stop.id}>
              {t("halt.inForce", { name: stop.node_name })} <Link to={`/node/${stop.node_id}/operations`}>{t("halt.see")}</Link>
            </span>
          ))}
          {machines.map((machine) => (
            <span key={machine.agent_id}>
              {t("halt.onMachine", { name: machine.name })} <Link to={`/node/${machine.node_id}/machine`}>{t("halt.see")}</Link>
            </span>
          ))}
        </div>
      )}
      {root && !whole && (
        <Button kind="danger" onClick={() => setStopping(true)} title={t("halt.stopAllHint")}>
          {t("halt.stopAll")}
        </Button>
      )}
      {stopping && root && <StopDialog node={root} name={rootName} onClose={() => setStopping(false)} onDone={halts.reload} />}
    </>
  );
}

// ── deployments ─────────────────────────────────────────────────────────

interface Definition {
  deploy: string[];
  before: string[];
  health: string[];
  health_tries: number;
  health_wait_seconds: number;
  rollback: string[];
  cwd: string;
  env: Record<string, string>;
  timeout_seconds: number;
  ordered: boolean;
}

interface Deployment {
  id: string;
  kind: string;
  version: string;
  previous_version: string | null;
  state: string;
  step: string;
  detail: string;
  by: string;
  ai: boolean;
  purpose: string;
  created_at: string;
  finished_at: string | null;
  steps: { operation: string; step: string | null; state: string; exit_code: number | null; reason: string }[];
}

interface Deploy {
  definition: Definition | null;
  live_version: string | null;
  earlier_version: string | null;
  before: { node_id: string | null; name: string; environment: string; live_version: string | null } | null;
  deployments: Deployment[];
  may_deploy: string;
  can_define: boolean;
}

const EMPTY: Definition = { deploy: [], before: [], health: [], health_tries: 5, health_wait_seconds: 5, rollback: [], cwd: "", env: {}, timeout_seconds: 600, ordered: true };

function DefinitionEditor({ node, initial, onClose, onSaved }: { node: { id: string }; initial: Definition | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const start = initial ?? EMPTY;
  const [deploy, setDeploy] = useState(start.deploy.join("\n"));
  const [before, setBefore] = useState(start.before.join("\n"));
  const [health, setHealth] = useState(start.health.join("\n"));
  const [rollback, setRollback] = useState(start.rollback.join("\n"));
  const [cwd, setCwd] = useState(start.cwd);
  const [env, setEnv] = useState(
    Object.entries(start.env)
      .map(([name, value]) => `${name}=${value}`)
      .join("\n"),
  );
  const [ordered, setOrdered] = useState(start.ordered);
  const { run, busy, error } = useAction();
  const area = (value: string, set: (value: string) => void, testid: string): ReactNode => (
    <textarea value={value} onChange={(event) => set(event.target.value)} rows={3} spellCheck={false} data-testid={testid} />
  );
  return (
    <Dialog title={t("deploy.define")} onClose={onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const definition: Definition = {
            ...start,
            deploy: lines(deploy),
            before: lines(before),
            health: lines(health),
            rollback: lines(rollback),
            cwd,
            env: Object.fromEntries(
              lines(env)
                .filter((line) => line.includes("="))
                .map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]),
            ),
            ordered,
          };
          if (await run(() => put(`/api/v1/nodes/${node.id}/deploy/definition`, definition))) {
            onSaved();
            onClose();
          }
        }}
      >
        <p className="hint">{t("deploy.defineIntro")}</p>
        <Field label={t("deploy.commandDeploy")} hint={t("op.commandHint")}>
          {area(deploy, setDeploy, "deploy-command")}
        </Field>
        <Field label={t("deploy.commandHealth")} hint={t("deploy.commandHealthHint")}>
          {area(health, setHealth, "health-command")}
        </Field>
        <Field label={t("deploy.commandRollback")} hint={t("deploy.commandRollbackHint")}>
          {area(rollback, setRollback, "rollback-command")}
        </Field>
        <Field label={t("deploy.commandBefore")} hint={t("deploy.commandBeforeHint")}>
          {area(before, setBefore, "before-command")}
        </Field>
        <Field label={t("deploy.cwd")}>
          <TextInput value={cwd} onChange={setCwd} placeholder="/srv/app" />
        </Field>
        <Field label={t("deploy.env")} hint={t("deploy.envHint")}>
          <textarea value={env} onChange={(event) => setEnv(event.target.value)} rows={2} spellCheck={false} />
        </Field>
        <label className="check">
          <input type="checkbox" checked={ordered} onChange={(event) => setOrdered(event.target.checked)} /> {t("deploy.ordered")}
        </label>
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

function deployTone(state: string): string {
  return state === "succeeded" ? "running" : state === "running" ? "starting" : state === "waiting" ? "waiting_approval" : "failed";
}

export function DeployTab({ node }: { node: { id: string; name?: string } }) {
  const { t } = useI18n();
  const shown = usePoll(() => get<Deploy>(`/api/v1/nodes/${node.id}/deploy`), [node.id], 3000);
  const [defining, setDefining] = useState(false);
  const [version, setVersion] = useState("");
  const [purpose, setPurpose] = useState("");
  const { run, busy, error } = useAction();
  if (!shown.data) return <Loading of={shown} />;
  const { definition, live_version: live, earlier_version: earlier, before, deployments, may_deploy: may, can_define: canDefine } = shown.data;
  const underWay = deployments.some((deployment) => deployment.state === "running" || deployment.state === "waiting");
  const start = (body: { version?: string }) => run(() => post(`/api/v1/nodes/${node.id}/deployments`, { ...body, purpose }).then(shown.reload));
  return (
    <>
      <section className="card">
        <div className="actions spread wrap">
          <h2>{t("deploy.title")}</h2>
          {canDefine && <Button onClick={() => setDefining(true)}>{definition ? t("deploy.change") : t("deploy.define")}</Button>}
        </div>
        {!definition ? (
          <p className="muted">{t("deploy.undefined")}</p>
        ) : (
          <>
            <p data-testid="live-version">
              {t("deploy.live")} <strong>{live ?? t("deploy.nothingLive")}</strong>
            </p>
            {before && definition.ordered && (
              <p className="hint">
                {t("deploy.comesFrom", { name: before.name, environment: before.environment })}
                {before.live_version ? ` ${t("deploy.thereLive", { version: before.live_version })}` : ""}
              </p>
            )}
            {!definition.rollback.length && <p className="warning">{t("deploy.noRollback")}</p>}
            {may !== "deny" && (
              <form
                className="inline-form"
                onSubmit={async (event) => {
                  event.preventDefault();
                  if (await start({ version })) setVersion("");
                }}
              >
                <Field label={t("deploy.version")}>
                  <TextInput value={version} onChange={setVersion} required placeholder={before?.live_version ?? "1.4.2"} />
                </Field>
                <Field label={t("op.purpose")}>
                  <TextInput value={purpose} onChange={setPurpose} />
                </Field>
                <ErrorText error={error} />
                <div className="actions wrap">
                  <Button type="submit" kind="primary" disabled={busy || underWay}>
                    {may === "approval" ? t("deploy.askApproval") : t("deploy.start")}
                  </Button>
                  {before?.live_version && before.live_version !== live && (
                    <Button disabled={busy || underWay} onClick={() => start({ version: before.live_version ?? undefined })}>
                      {t("deploy.promote", { version: before.live_version })}
                    </Button>
                  )}
                  {earlier && (
                    <ConfirmButton
                      kind="danger"
                      title={t("deploy.back")}
                      message={t("deploy.backAsk", { version: earlier })}
                      confirmLabel={t("deploy.back")}
                      disabled={underWay}
                      action={() => post(`/api/v1/nodes/${node.id}/deployments`, { purpose }).then(shown.reload)}
                    >
                      {t("deploy.backTo", { version: earlier })}
                    </ConfirmButton>
                  )}
                </div>
              </form>
            )}
          </>
        )}
      </section>
      <section className="card">
        <h2>{t("deploy.history")}</h2>
        {deployments.length === 0 ? (
          <p className="muted">{t("deploy.none")}</p>
        ) : (
          <table>
            <tbody>
              {deployments.map((deployment) => (
                <tr key={deployment.id} data-testid="deployment">
                  <td>
                    <span className={`badge session-${deployTone(deployment.state)}`}>{label(t, "deploy.state", deployment.state)}</span>
                  </td>
                  <td>
                    <strong>{deployment.version}</strong> {deployment.kind === "rollback" && <span className="muted">{t("deploy.kindBack")}</span>}
                    <div className="hint">{deployment.detail || (deployment.step ? t("deploy.at", { step: deployment.step }) : "")}</div>
                    <div className="actions wrap">
                      {deployment.steps.map((step) => (
                        <Link key={step.operation} to={`/operation/${step.operation}`}>
                          {step.step} <OpState op={step} />
                        </Link>
                      ))}
                    </div>
                  </td>
                  <td>{deployment.ai ? t("op.aiOf", { name: deployment.by }) : deployment.by}</td>
                  <td>
                    <Time at={deployment.created_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <DeployWindows node={node} />
      <DeployGroups node={node} />
      {defining && <DefinitionEditor node={node} initial={definition} onClose={() => setDefining(false)} onSaved={shown.reload} />}
    </>
  );
}

/** What waits for the caller's yes or no, for the home page. */
export function ApprovalsBrief({ approvals, mine }: { approvals: { id: string; node_name: string; summary: string; by: string; ai: boolean; risk: string[] }[]; mine: number }) {
  const { t } = useI18n();
  if (approvals.length === 0 && mine === 0) return null;
  return (
    <section className="card attention" data-testid="approvals-brief">
      <h2>{t("approval.title")}</h2>
      {approvals.length > 0 && (
        <ul className="plain">
          {approvals.map((op) => (
            <li key={op.id}>
              <Link to="/approvals">
                <code>{op.summary}</code>
              </Link>{" "}
              <span className="muted">
                {op.node_name} · {op.ai ? t("op.aiOf", { name: op.by }) : op.by}
              </span>{" "}
              <Risk tags={op.risk} />
            </li>
          ))}
        </ul>
      )}
      {mine > 0 && (
        <p>
          <Link to="/approvals">{t("approval.mineWaiting", { count: mine })}</Link>
        </p>
      )}
    </section>
  );
}
