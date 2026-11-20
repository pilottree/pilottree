// Batches: the same thing done to several nodes — the first alone, the
// rest once whoever asked has looked at how that went and says to go on,
// and none after one that failed.
import { useMemo, useState } from "react";

import { get, post, type Tree } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ErrorText, Field, Link, Loading, Select, TextInput, Time, useAction, useLoad, usePoll } from "../ui";
import { ParamFields, paramsOf, type ModuleOperation } from "./extensions";

interface Member {
  position: number;
  node_id: string;
  node_name: string;
  state: string;
  operation: { id: string; state: string | null; exit_code: number | null; reason: string | null } | null;
}

interface Batch {
  id: string;
  capability: string;
  kind: string;
  summary: string;
  purpose: string;
  step_size: number;
  state: string;
  detail: string;
  by: string;
  mine: boolean;
  created_at: string;
  finished_at: string | null;
  can: { confirm: boolean; cancel: boolean };
  members?: Member[];
}

/** One batch: every node's turn, and what whoever started it may do next. */
function BatchCard({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { t } = useI18n();
  const batch = usePoll(() => get<{ batch: Batch }>(`/api/v1/batches/${id}`), [id], 3000);
  const { run, busy, error } = useAction();
  if (!batch.data) return <Loading of={batch} />;
  const shown = batch.data.batch;
  const act = (what: string) =>
    run(async () => {
      await post(`/api/v1/batches/${id}/${what}`);
      batch.reload();
      onChanged();
    });
  return (
    <section className={shown.state === "confirm" ? "card attention" : "card"} data-testid="batch">
      <div className="actions spread wrap">
        <h2>
          <code>{shown.summary}</code> <span className={`badge batch-${shown.state}`}>{label(t, "batch.state", shown.state)}</span>
        </h2>
        <span className="hint">
          {shown.by} · <Time at={shown.created_at} />
        </span>
      </div>
      {shown.purpose && <p>{shown.purpose}</p>}
      {shown.state === "confirm" && <p>{t("batch.confirmAsk", { count: (shown.members ?? []).filter((member) => member.state === "pending").length, step: shown.step_size })}</p>}
      {shown.detail && <p className={shown.state === "failed" ? "error" : "hint"}>{shown.detail}</p>}
      <table className="compact" data-testid="batch-members">
        <tbody>
          {(shown.members ?? []).map((member) => (
            <tr key={member.position}>
              <td>{member.position + 1}</td>
              <td>
                <Link to={`/node/${member.node_id}/operations`}>{member.node_name}</Link>
              </td>
              <td>
                <span className={`badge member-${member.state}`}>{label(t, "batch.member", member.state)}</span>
              </td>
              <td>
                {member.operation && (
                  <Link to={`/operation/${member.operation.id}`}>
                    {label(t, "op.state", member.operation.state ?? "accepted")}
                    {member.operation.exit_code ? ` (${member.operation.exit_code})` : ""}
                  </Link>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <ErrorText error={error} />
      {(shown.can.confirm || shown.can.cancel) && (
        <div className="actions">
          {shown.can.cancel && (
            <Button disabled={busy} onClick={() => act("cancel")}>
              {t("batch.stop")}
            </Button>
          )}
          {shown.can.confirm && (
            <Button kind="primary" disabled={busy} onClick={() => act("confirm")}>
              {t("batch.goOn")}
            </Button>
          )}
        </div>
      )}
    </section>
  );
}

/** Choosing the nodes and what is done to each. */
function NewBatch({ onBegun }: { onBegun: (id: string) => void }) {
  const { t } = useI18n();
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const modules = useLoad(() => get<{ extensions: { name: string; operations: ModuleOperation[] }[] }>("/api/v1/extensions"), []);
  const [type, setType] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [kind, setKind] = useState("exec");
  const [command, setCommand] = useState("");
  const [verb, setVerb] = useState("restart");
  const [values, setValues] = useState<Record<string, string>>({});
  const [purpose, setPurpose] = useState("");
  const [step, setStep] = useState("1");
  const { run, busy, error } = useAction();
  const nodes = useMemo(() => (tree.data?.nodes ?? []).filter((node) => !node.placeholder && node.id !== tree.data?.root), [tree.data]);
  if (!tree.data) return <Loading of={tree} />;
  const types = [...new Set(nodes.map((node) => node.type ?? ""))].sort();
  const listed = nodes.filter((node) => !type || node.type === type);
  // A module's operations, for the kind of node that was picked.
  const offered = (modules.data?.extensions ?? []).flatMap((module) => module.operations.filter((operation) => !type || operation.node_types.includes(type)).map((operation) => ({ ...operation, module: module.name })));
  const operation = offered.find((candidate) => candidate.capability === kind);
  const request = () =>
    kind === "exec"
      ? { kind, argv: command.split("\n").filter((line, index, all) => line !== "" || index < all.length - 1), purpose }
      : kind === "service"
        ? { kind, verb, purpose }
        : { kind: "extension", operation: kind, params: operation ? paramsOf(operation, values) : {}, purpose };
  const name = (id: string) => nodes.find((node) => node.id === id)?.name ?? id;
  return (
    <section className="card" data-testid="batch-new">
      <h2>{t("batch.new")}</h2>
      <p className="hint">{t("batch.intro")}</p>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          await run(async () => {
            const begun = await post<{ batch: Batch }>("/api/v1/batches", { nodes: chosen, step_size: Number(step) || 1, request: request() });
            setChosen([]);
            onBegun(begun.batch.id);
          });
        }}
      >
        <Field label={t("batch.kindOfNode")}>
          <Select
            value={type}
            onChange={(value) => {
              setType(value);
              setChosen([]);
            }}
            options={[{ value: "", label: t("batch.anyKind") }, ...types.map((value) => ({ value, label: label(t, "nodeType", value) }))]}
          />
        </Field>
        <fieldset className="choices" data-testid="batch-nodes">
          <legend>{t("batch.nodes")}</legend>
          {listed.map((node) => (
            <label key={node.id}>
              <input type="checkbox" checked={chosen.includes(node.id)} onChange={(event) => setChosen(event.target.checked ? [...chosen, node.id] : chosen.filter((id) => id !== node.id))} />
              {node.name}
            </label>
          ))}
        </fieldset>
        {chosen.length > 0 && <p className="hint">{t("batch.order", { first: name(chosen[0]!), rest: chosen.slice(1).map(name).join(", ") || "—" })}</p>}
        <Field label={t("op.kindLabel")}>
          <Select
            value={kind}
            onChange={(value) => {
              setKind(value);
              setValues({});
            }}
            options={[
              { value: "exec", label: label(t, "op.kind", "exec") },
              { value: "service", label: label(t, "op.kind", "service") },
              ...offered.map((candidate) => ({ value: candidate.capability, label: `${candidate.name} — ${candidate.module}` })),
            ]}
          />
        </Field>
        {kind === "exec" && (
          <Field label={t("op.command")} hint={t("op.commandHint")}>
            <textarea value={command} onChange={(event) => setCommand(event.target.value)} rows={4} spellCheck={false} required data-testid="batch-command" />
          </Field>
        )}
        {kind === "service" && (
          <Field label={t("op.verb")}>
            <Select value={verb} onChange={setVerb} options={["restart", "start", "stop"].map((value) => ({ value, label: t(`op.verb.${value}`) }))} />
          </Field>
        )}
        {operation && <ParamFields params={operation.params} values={values} onChange={setValues} />}
        <Field label={t("batch.stepSize")} hint={t("batch.stepSizeHint")}>
          <TextInput value={step} onChange={setStep} inputMode="numeric" required />
        </Field>
        <Field label={t("op.purpose")}>
          <TextInput value={purpose} onChange={setPurpose} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy || chosen.length < 2}>
            {t("batch.begin")}
          </Button>
        </div>
      </form>
    </section>
  );
}

export function BatchesPage() {
  const { t } = useI18n();
  const list = usePoll(() => get<{ batches: Batch[] }>("/api/v1/batches"), [], 5000);
  if (!list.data) return <Loading of={list} />;
  return (
    <div className="narrow">
      <h1>{t("batch.title")}</h1>
      <p>
        <Link to="/approvals">{t("nav.approvals")}</Link>
      </p>
      <NewBatch onBegun={list.reload} />
      {list.data.batches.length === 0 && <p className="muted">{t("batch.none")}</p>}
      {list.data.batches.slice(0, 20).map((batch) => (
        <BatchCard key={batch.id} id={batch.id} onChanged={list.reload} />
      ))}
    </div>
  );
}
