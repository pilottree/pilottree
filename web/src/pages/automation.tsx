// Tasks that run by themselves — an AI session started by the clock or
// by something that happened, as an identity nobody is behind — and those
// identities.
import { useState } from "react";

import { del, get, post, put, type Registry, type Subjects } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, Time, useAction, useLoad, usePoll } from "../ui";

interface Run {
  id: string;
  session: string | null;
  cause: string;
  state: string;
  detail: string;
  turn: string | null;
  delivery: string | null;
  started_at: string;
}

interface Task {
  id: string;
  name: string;
  machine: { agent_id: string; name: string };
  service: { id: string; username: string };
  runtime: string;
  prompt: string;
  every_minutes: number | null;
  on_event: string | null;
  max_minutes: number;
  recipient: { id: string; username: string | null } | null;
  deliver: boolean;
  enabled: boolean;
  next_at: string | null;
  runs: Run[];
}

interface Tasks {
  tasks: Task[];
  services: { id: string; username: string; display_name: string }[];
  machines: { agent_id: string; name: string; runtimes: { key: string; name: string }[] | null }[];
  can: { change: boolean };
}

function TaskEditor({ node, lists, task, onClose, onSaved }: { node: string; lists: Tasks; task: Task | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const people = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const registry = useLoad(() => get<Registry>("/api/v1/registry"), []);
  const [name, setName] = useState(task?.name ?? "");
  const [service, setService] = useState(task?.service.id ?? lists.services[0]?.id ?? "");
  const [machine, setMachine] = useState(task?.machine.agent_id ?? lists.machines[0]?.agent_id ?? "");
  const [runtime, setRuntime] = useState(task?.runtime ?? "");
  const [prompt, setPrompt] = useState(task?.prompt ?? "");
  const [every, setEvery] = useState(task?.every_minutes ? String(task.every_minutes) : "");
  const [onEvent, setOnEvent] = useState(task?.on_event ?? "");
  const [most, setMost] = useState(String(task?.max_minutes ?? 30));
  const [recipient, setRecipient] = useState(task?.recipient?.id ?? "");
  const [deliver, setDeliver] = useState(task?.deliver ?? false);
  const [enabled, setEnabled] = useState(task?.enabled ?? true);
  const { run, busy, error } = useAction();
  const runtimes = lists.machines.find((candidate) => candidate.agent_id === machine)?.runtimes ?? [];
  const kind = runtimes.some((candidate) => candidate.key === runtime) ? runtime : (runtimes[0]?.key ?? "");
  // What a task itself brings about would start it again.
  const events = (registry.data?.event_types ?? []).map((type) => type.key).filter((key) => !/^(automation|session|turn|delivery)\./.test(key));
  const body = {
    name,
    agent_id: machine,
    service_id: service,
    runtime: kind,
    prompt,
    every_minutes: every ? Number(every) : null,
    on_event: onEvent || null,
    max_minutes: Number(most) || 30,
    recipient_id: recipient || null,
    deliver,
    enabled,
  };
  return (
    <Dialog title={task ? t("task.change") : t("task.define")} onClose={onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => (task ? put(`/api/v1/automations/${task.id}`, body) : post(`/api/v1/nodes/${node}/automations`, body)))) {
            onSaved();
            onClose();
          }
        }}
      >
        <Field label={t("task.name")}>
          <TextInput value={name} onChange={setName} required />
        </Field>
        <Field label={t("task.prompt")} hint={t("task.promptHint")}>
          <textarea value={prompt} onChange={(event) => setPrompt(event.target.value)} rows={5} required data-testid="task-prompt" />
        </Field>
        <div className="grid">
          <Field label={t("task.service")} hint={t("task.serviceHint")}>
            <Select value={service} onChange={setService} options={lists.services.map((candidate) => ({ value: candidate.id, label: `${candidate.display_name} (${candidate.username})` }))} />
          </Field>
          <Field label={t("task.machine")}>
            <Select value={machine} onChange={setMachine} options={lists.machines.map((candidate) => ({ value: candidate.agent_id, label: candidate.name }))} />
          </Field>
          <Field label={t("session.runtime")}>
            <Select value={kind} onChange={setRuntime} options={runtimes.map((candidate) => ({ value: candidate.key, label: candidate.name }))} />
          </Field>
          <Field label={t("task.every")} hint={t("task.everyHint")}>
            <TextInput value={every} onChange={setEvery} inputMode="numeric" />
          </Field>
          <Field label={t("task.onEvent")} hint={t("task.onEventHint")}>
            <Select value={onEvent} onChange={setOnEvent} options={[{ value: "", label: "—" }, ...events.map((key) => ({ value: key, label: label(t, "event", key) }))]} />
          </Field>
          <Field label={t("task.most")}>
            <TextInput value={most} onChange={setMost} inputMode="numeric" required />
          </Field>
          <Field label={t("task.recipient")}>
            <Select value={recipient} onChange={setRecipient} options={[{ value: "", label: "—" }, ...(people.data?.accounts ?? []).filter((account) => account.status === "active").map((account) => ({ value: account.id, label: `${account.display_name} (${account.username})` }))]} />
          </Field>
        </div>
        <label className="check">
          <input type="checkbox" checked={deliver} onChange={(event) => setDeliver(event.target.checked)} /> {t("task.deliver")}
        </label>
        <label className="check">
          <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> {t("task.enabled")}
        </label>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy || !service || !machine || !kind}>
            {t("common.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** The tasks defined on a node, and how their runs went. */
export function Tasks({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const shown = usePoll(() => get<Tasks>(`/api/v1/nodes/${node.id}/automations`), [node.id], 5000);
  const [editing, setEditing] = useState<Task | "new" | null>(null);
  const { run, busy, error } = useAction();
  if (!shown.data) return <Loading of={shown} />;
  const { tasks, can } = shown.data;
  if (tasks.length === 0 && !can.change) return null;
  return (
    <section className="card" data-testid="tasks">
      <div className="actions spread wrap">
        <h2>{t("task.title")}</h2>
        {can.change && <Button onClick={() => setEditing("new")}>{t("task.define")}</Button>}
      </div>
      <p className="hint">{t("task.intro")}</p>
      {can.change && shown.data.services.length === 0 && <p className="warning">{t("task.noServices")}</p>}
      <ErrorText error={error} />
      {tasks.map((task) => (
        <div key={task.id} className="task" data-testid="task">
          <div className="actions spread wrap">
            <h3>
              {task.name} {!task.enabled && <span className="badge">{t("task.off")}</span>}
            </h3>
            {can.change && (
              <div className="actions">
                <Button disabled={busy} onClick={() => run(() => post(`/api/v1/automations/${task.id}/run`).then(shown.reload))}>
                  {t("task.runNow")}
                </Button>
                <Button onClick={() => setEditing(task)}>{t("task.change")}</Button>
                <ConfirmButton title={t("task.remove")} message={t("task.removeAsk", { name: task.name })} confirmLabel={t("task.remove")} kind="danger" action={() => del(`/api/v1/automations/${task.id}`).then(shown.reload)}>
                  {t("task.remove")}
                </ConfirmButton>
              </div>
            )}
          </div>
          <p className="hint">
            {t("task.as", { service: task.service.username, machine: task.machine.name })}
            {task.every_minutes ? ` · ${t("task.everyN", { minutes: task.every_minutes })}` : ""}
            {task.on_event ? ` · ${t("task.when", { event: label(t, "event", task.on_event) })}` : ""}
            {task.deliver ? ` · ${t("task.delivers")}` : ""}
          </p>
          <blockquote className="instruction">{task.prompt}</blockquote>
          {task.runs.length > 0 && (
            <table className="compact" data-testid="task-runs">
              <tbody>
                {task.runs.map((one) => (
                  <tr key={one.id}>
                    <td>
                      <span className={`badge run-${one.state}`}>{label(t, "task.state", one.state)}</span>
                    </td>
                    <td>
                      <Time at={one.started_at} /> <span className="muted">{label(t, "task.cause", one.cause)}</span>
                      {one.detail && <div className="hint">{one.detail}</div>}
                    </td>
                    <td>
                      {one.turn && <Link to={`/turn/${one.turn}`}>{t("task.whatItDid")}</Link>} {one.delivery && <Link to={`/delivery/${one.delivery}`}>{t("task.itsDelivery")}</Link>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ))}
      {editing && <TaskEditor node={node.id} lists={shown.data} task={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={shown.reload} />}
    </section>
  );
}

interface Service {
  id: string;
  username: string;
  display_name: string;
  status: string;
  linux_username: string | null;
  tokens: number;
  tasks: number;
}

/** Administration: the identities nobody is behind. */
export function ServicesAdmin() {
  const { t } = useI18n();
  const list = useLoad(() => get<{ services: Service[] }>("/api/v1/admin/services"), []);
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [token, setToken] = useState<{ of: string; token: string } | null>(null);
  const [naming, setNaming] = useState<Service | null>(null);
  const [tokenName, setTokenName] = useState("");
  const { run, busy, error } = useAction();
  if (!list.data) return <Loading of={list} />;
  return (
    <>
      <section className="card">
        <h2>{t("service.title")}</h2>
        <p className="hint">{t("service.intro")}</p>
        {list.data.services.length === 0 ? (
          <p className="muted">{t("service.none")}</p>
        ) : (
          <table data-testid="services">
            <tbody>
              {list.data.services.map((service) => (
                <tr key={service.id}>
                  <td>
                    <strong>{service.display_name}</strong> <code>{service.username}</code> {service.status !== "active" && <span className="badge">{label(t, "accountStatus", service.status)}</span>}
                  </td>
                  <td className="hint">{t("service.counts", { tasks: service.tasks, tokens: service.tokens })}</td>
                  <td>
                    <Button onClick={() => setNaming(service)}>{t("service.token")}</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {token && (
          <div data-testid="service-token">
            <p className="warning">{t("service.tokenOnce", { name: token.of })}</p>
            <Copyable text={token.token} />
          </div>
        )}
      </section>
      <section className="card">
        <h2>{t("service.make")}</h2>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            if (await run(() => post("/api/v1/admin/services", { username, display_name: name }))) {
              setUsername("");
              setName("");
              list.reload();
            }
          }}
        >
          <div className="grid">
            <Field label={t("service.username")}>
              <TextInput value={username} onChange={setUsername} required />
            </Field>
            <Field label={t("service.name")}>
              <TextInput value={name} onChange={setName} required />
            </Field>
          </div>
          <ErrorText error={error} />
          <div className="actions">
            <Button type="submit" kind="primary" disabled={busy}>
              {t("service.makeIt")}
            </Button>
          </div>
        </form>
      </section>
      {naming && (
        <Dialog title={t("service.tokenFor", { name: naming.username })} onClose={() => setNaming(null)}>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              const of = naming.username;
              if (
                await run(async () => {
                  const made = await post<{ token: string }>(`/api/v1/admin/services/${naming.id}/tokens`, { name: tokenName });
                  setToken({ of, token: made.token });
                })
              ) {
                setNaming(null);
                setTokenName("");
                list.reload();
              }
            }}
          >
            <p className="hint">{t("service.tokenHint")}</p>
            <Field label={t("service.tokenName")}>
              <TextInput value={tokenName} onChange={setTokenName} required />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button onClick={() => setNaming(null)}>{t("common.cancel")}</Button>
              <Button type="submit" kind="primary" disabled={busy}>
                {t("service.tokenMake")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}
