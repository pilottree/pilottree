// When deployments happen on a node and below — a period in which none
// does, the hours in which they are let through — and nodes that are
// deployed together, in order.
import { useState } from "react";

import { del, get, post, type Tree } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, ErrorText, Field, Link, Loading, TextInput, Time, useAction, useLoad, usePoll } from "../ui";

interface Window {
  id: string;
  node_id: string;
  node_name: string;
  inherited: boolean;
  kind: "freeze" | "hours";
  starts_at: string | null;
  ends_at: string | null;
  days: number[];
  from: string | null;
  to: string | null;
  offset_minutes: number;
  reason: string;
  set_by: string;
}

interface Windows {
  windows: Window[];
  held: { held: string; why: string; node_name: string; until?: string } | null;
  can: { change: boolean };
}

/** `+08:00`, from minutes ahead of UTC. */
function offsetText(minutes: number): string {
  const sign = minutes < 0 ? "-" : "+";
  const abs = Math.abs(minutes);
  return `${sign}${String(Math.floor(abs / 60)).padStart(2, "0")}:${String(abs % 60).padStart(2, "0")}`;
}

export function DeployWindows({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const shown = usePoll(() => get<Windows>(`/api/v1/nodes/${node.id}/deploy/windows`), [node.id], 15000);
  const [kind, setKind] = useState<"freeze" | "hours">("freeze");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [days, setDays] = useState<number[]>([1, 2, 3, 4, 5]);
  const [reason, setReason] = useState("");
  const { run, busy, error } = useAction();
  if (!shown.data) return <Loading of={shown} />;
  const { windows, held, can } = shown.data;
  // The clock of whoever sets it: hours are kept with how far it is from UTC.
  const offset = -new Date().getTimezoneOffset();
  const body = () =>
    kind === "freeze" ? { kind, starts_at: new Date(from).toISOString(), ends_at: new Date(to).toISOString(), reason } : { kind, days, from, to, offset_minutes: offset, reason };
  return (
    <section className="card" data-testid="deploy-windows">
      <h2>{t("window.title")}</h2>
      {held && (
        <p className="warning" data-testid="deploy-held">
          {held.held === "frozen" ? t("window.heldFrozen", { name: held.node_name }) : t("window.heldHours", { name: held.node_name })} {held.until && <Time at={held.until} />}
        </p>
      )}
      {windows.length === 0 ? (
        <p className="muted">{t("window.none")}</p>
      ) : (
        <table className="compact">
          <tbody>
            {windows.map((window) => (
              <tr key={window.id}>
                <td>
                  {window.kind === "freeze" ? (
                    <>
                      {t("window.freeze")} <Time at={window.starts_at} /> – <Time at={window.ends_at} />
                    </>
                  ) : (
                    t("window.hours", { days: window.days.map((day) => t(`window.day.${day}`)).join(" "), from: window.from ?? "", to: window.to ?? "", offset: offsetText(window.offset_minutes) })
                  )}
                  {window.reason && <div className="hint">{window.reason}</div>}
                </td>
                <td className="hint">
                  {window.inherited ? t("window.from", { name: window.node_name }) : ""} {window.set_by}
                </td>
                <td>
                  {can.change && !window.inherited && (
                    <ConfirmButton title={t("window.lift")} message={t("window.liftAsk")} confirmLabel={t("window.lift")} action={() => del(`/api/v1/deploy/windows/${window.id}`).then(shown.reload)}>
                      {t("window.lift")}
                    </ConfirmButton>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {can.change && (
        <details>
          <summary>{t("window.set")}</summary>
          <p className="hint">{t("window.setHint")}</p>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (await run(() => post(`/api/v1/nodes/${node.id}/deploy/windows`, body()))) {
                setReason("");
                shown.reload();
              }
            }}
          >
            <Field label={t("window.kind")}>
              <select
                value={kind}
                onChange={(event) => {
                  setKind(event.target.value as "freeze" | "hours");
                  setFrom("");
                  setTo("");
                }}
              >
                <option value="freeze">{t("window.kindFreeze")}</option>
                <option value="hours">{t("window.kindHours")}</option>
              </select>
            </Field>
            {kind === "hours" && (
              <fieldset className="choices">
                <legend>{t("window.days")}</legend>
                {[1, 2, 3, 4, 5, 6, 7].map((day) => (
                  <label key={day}>
                    <input type="checkbox" checked={days.includes(day)} onChange={(event) => setDays(event.target.checked ? [...days, day].sort() : days.filter((other) => other !== day))} />
                    {t(`window.day.${day}`)}
                  </label>
                ))}
              </fieldset>
            )}
            <Field label={t("window.fromLabel")} hint={kind === "hours" ? t("window.clock", { offset: offsetText(offset) }) : undefined}>
              <input type={kind === "freeze" ? "datetime-local" : "time"} value={from} onChange={(event) => setFrom(event.target.value)} required data-testid="window-from" />
            </Field>
            <Field label={t("window.toLabel")}>
              <input type={kind === "freeze" ? "datetime-local" : "time"} value={to} onChange={(event) => setTo(event.target.value)} required data-testid="window-to" />
            </Field>
            <Field label={t("window.reason")}>
              <TextInput value={reason} onChange={setReason} />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button type="submit" kind="primary" disabled={busy}>
                {t("window.setIt")}
              </Button>
            </div>
          </form>
        </details>
      )}
    </section>
  );
}

interface Group {
  id: string;
  node_id: string;
  name: string;
  kept_here: boolean;
  members: { node_id: string; name: string }[];
  runs: {
    id: string;
    version: string;
    state: string;
    detail: string;
    by: string;
    created_at: string;
    deployments: { id: string; node_id: string; node_name: string | null; kind: string; version: string; state: string }[];
  }[];
  can: { define: boolean; deploy: boolean };
}

function GroupCard({ group, onChanged }: { group: Group; onChanged: () => void }) {
  const { t } = useI18n();
  const [version, setVersion] = useState("");
  const [purpose, setPurpose] = useState("");
  const { run, busy, error } = useAction();
  const underWay = group.runs.some((one) => one.state === "running");
  return (
    <div className="group" data-testid="deploy-group">
      <div className="actions spread wrap">
        <h3>{group.name}</h3>
        {group.can.define && (
          <ConfirmButton title={t("group.remove")} message={t("group.removeAsk", { name: group.name })} confirmLabel={t("group.remove")} kind="danger" action={() => del(`/api/v1/deploy/groups/${group.id}`).then(onChanged)}>
            {t("group.remove")}
          </ConfirmButton>
        )}
      </div>
      <ol className="inline">
        {group.members.map((member) => (
          <li key={member.node_id}>
            <Link to={`/node/${member.node_id}/deploy`}>{member.name}</Link>
          </li>
        ))}
      </ol>
      {group.can.deploy && (
        <form
          className="inline-form"
          onSubmit={async (event) => {
            event.preventDefault();
            if (await run(() => post(`/api/v1/deploy/groups/${group.id}/deployments`, { version, purpose }))) {
              setVersion("");
              onChanged();
            }
          }}
        >
          <Field label={t("deploy.version")}>
            <TextInput value={version} onChange={setVersion} required />
          </Field>
          <Field label={t("op.purpose")}>
            <TextInput value={purpose} onChange={setPurpose} />
          </Field>
          <Button type="submit" kind="primary" disabled={busy || underWay}>
            {t("group.deploy")}
          </Button>
        </form>
      )}
      <ErrorText error={error} />
      {group.runs.map((one) => (
        <div key={one.id} className="run" data-testid="group-run">
          <p>
            <span className={`badge deploy-${one.state}`}>{label(t, "group.state", one.state)}</span> <strong>{one.version}</strong>{" "}
            <span className="muted">
              {one.by} <Time at={one.created_at} />
            </span>
          </p>
          {one.detail && <p className="hint">{one.detail}</p>}
          <ol className="inline">
            {one.deployments.map((deployment) => (
              <li key={deployment.id}>
                <Link to={`/node/${deployment.node_id}/deploy`}>{deployment.node_name ?? "—"}</Link> {deployment.kind === "rollback" ? t("deploy.kindBack") : ""} <span className="muted">{label(t, "deploy.state", deployment.state)}</span>
              </li>
            ))}
          </ol>
        </div>
      ))}
    </div>
  );
}

export function DeployGroups({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const shown = usePoll(() => get<{ groups: Group[]; can: { define: boolean } }>(`/api/v1/nodes/${node.id}/deploy/groups`), [node.id], 4000);
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const [name, setName] = useState("");
  const [members, setMembers] = useState<string[]>([]);
  const { run, busy, error } = useAction();
  if (!shown.data) return <Loading of={shown} />;
  const { groups, can } = shown.data;
  if (groups.length === 0 && !can.define) return null;
  // The nodes below this one: what a group kept here can be made of.
  const below = (() => {
    const nodes = tree.data?.nodes ?? [];
    const found: { id: string; name: string }[] = [];
    const walk = (parent: string, prefix: string) => {
      for (const child of nodes.filter((candidate) => candidate.parent_id === parent && !candidate.placeholder)) {
        found.push({ id: child.id, name: `${prefix}${child.name ?? ""}` });
        walk(child.id, `${prefix}${child.name ?? ""} / `);
      }
    };
    walk(node.id, "");
    return found;
  })();
  return (
    <section className="card" data-testid="deploy-groups">
      <h2>{t("group.title")}</h2>
      <p className="hint">{t("group.intro")}</p>
      {groups.map((group) => (
        <GroupCard key={group.id} group={group} onChanged={shown.reload} />
      ))}
      {can.define && below.length >= 2 && (
        <details>
          <summary>{t("group.define")}</summary>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (await run(() => post(`/api/v1/nodes/${node.id}/deploy/groups`, { name, members }))) {
                setName("");
                setMembers([]);
                shown.reload();
              }
            }}
          >
            <Field label={t("group.name")}>
              <TextInput value={name} onChange={setName} required />
            </Field>
            <fieldset className="choices" data-testid="group-members">
              <legend>{t("group.members")}</legend>
              {below.map((candidate) => (
                <label key={candidate.id}>
                  <input type="checkbox" checked={members.includes(candidate.id)} onChange={(event) => setMembers(event.target.checked ? [...members, candidate.id] : members.filter((id) => id !== candidate.id))} />
                  {candidate.name}
                </label>
              ))}
            </fieldset>
            {members.length > 0 && <p className="hint">{t("group.order", { names: members.map((id) => below.find((candidate) => candidate.id === id)?.name ?? "").join(" → ") })}</p>}
            <ErrorText error={error} />
            <div className="actions">
              <Button type="submit" kind="primary" disabled={busy || members.length < 2}>
                {t("group.save")}
              </Button>
            </div>
          </form>
        </details>
      )}
    </section>
  );
}
