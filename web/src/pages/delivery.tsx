// Deliveries — a session's work on its way to the main branch — and work
// items, which gather what belongs to one aim.
import { useState } from "react";

import { type Subjects, type Tree, del, get, patch, post, put } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";
import { type Comment, Review, type Reviewed } from "./review";
import { OutcomeBadge, Patch, RiskTags, Timeline, VerifiedBadge, turnTitle } from "./timeline";
import { ReleaseNotes } from "./memory";

interface DeliveryRow {
  id: string;
  title: string;
  description: string;
  state: string;
  session: { id: string; name: string };
  session_gone: boolean;
  node: { id: string; name: string };
  by: string;
  mine: boolean;
  target: string;
  head_commit: string;
  merged_commit: string;
  dirty: boolean;
  conflicts: string[];
  required: boolean;
  own_approval: boolean;
  checks_defined: number;
  checks_passed: number;
  checks_failed: number;
  files: number;
  added: number;
  removed: number;
  error: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string;
  created_at: string;
  updated_at: string;
  merged_at: string | null;
  can: { approve: boolean; reject: boolean; withdraw: boolean; comment?: boolean; hand_back?: boolean; update_branch?: boolean };
}

interface Delivery extends DeliveryRow {
  comments?: Comment[];
  follows?: Reviewed["follows"];
  can_read: boolean;
  checks: { name: string; command: string; timeout_seconds: number }[];
  results: { name: string; ok: boolean; exit: number; millis: number; output: string; truncated: boolean }[];
  file_list: { path: string; status: string; added: number; removed: number; binary: boolean }[];
  patch?: string;
  patch_truncated: boolean;
  content_expired_at?: string | null;
  turns: { id: string; number: number; title: string; category: string; outcome: "done" | "failed" | "interrupted"; reverted: boolean; files: number; added: number; removed: number; risk: string[]; verified: "passed" | "failed" | "none"; ended_at: string }[];
  work_items: { id: string; title: string }[];
}

export function DeliveryState({ state }: { state: string }) {
  const { t } = useI18n();
  return <span className={`badge delivery-${state}`}>{label(t, "delivery.state", state)}</span>;
}

function Checks({ delivery }: { delivery: Pick<DeliveryRow, "checks_defined" | "checks_passed" | "checks_failed" | "state"> }) {
  const { t } = useI18n();
  if (delivery.checks_defined === 0) return <span className="muted">{t("delivery.noChecks")}</span>;
  if (delivery.state === "checking") return <span className="muted">{t("delivery.checksRunning")}</span>;
  return (
    <span className={delivery.checks_failed > 0 ? "error" : "ok"}>
      {t("delivery.checksOf", { passed: delivery.checks_passed, all: delivery.checks_passed + delivery.checks_failed })}
    </span>
  );
}

export function DeliveryTable({ deliveries, showNode }: { deliveries: DeliveryRow[]; showNode: boolean }) {
  const { t } = useI18n();
  if (deliveries.length === 0) return <p className="muted">{t("delivery.none")}</p>;
  return (
    <div className="scroll">
      <table data-testid="deliveries">
        <thead>
          <tr>
            <th>{t("delivery.what")}</th>
            <th>{t("delivery.stateLabel")}</th>
            <th>{t("delivery.by")}</th>
            {showNode && <th>{t("delivery.node")}</th>}
            <th>{t("delivery.checks")}</th>
            <th>{t("delivery.change")}</th>
            <th>{t("delivery.when")}</th>
          </tr>
        </thead>
        <tbody>
          {deliveries.map((delivery) => (
            <tr key={delivery.id}>
              <td>
                <Link to={`/delivery/${delivery.id}`}>{delivery.title}</Link>
              </td>
              <td>
                <DeliveryState state={delivery.state} />
              </td>
              <td>{delivery.by}</td>
              {showNode && (
                <td>
                  <Link to={`/node/${delivery.node.id}/delivery`}>{delivery.node.name}</Link>
                </td>
              )}
              <td>
                <Checks delivery={delivery} />
              </td>
              <td>{delivery.files > 0 ? t("turn.changed", { files: delivery.files, added: delivery.added, removed: delivery.removed }) : "—"}</td>
              <td>
                <Time at={delivery.updated_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function DeliveriesPage() {
  const { t } = useI18n();
  const [show, setShow] = useState("open");
  const list = usePoll(() => get<{ deliveries: DeliveryRow[] }>(`/api/v1/deliveries?show=${show}`), [show], 6000);
  return (
    <>
      <h1>{t("delivery.title")}</h1>
      <p className="hint">{t("delivery.intro")}</p>
      <section className="card">
        <div className="row">
          <Select
            value={show}
            onChange={setShow}
            options={["open", "for_me", "mine", "all"].map((value) => ({ value, label: label(t, "delivery.show", value) }))}
          />
        </div>
        {list.data ? <DeliveryTable deliveries={list.data.deliveries} showNode /> : <Loading of={list} />}
      </section>
    </>
  );
}

function Decide({ delivery, action, onClose, onDone }: { delivery: Delivery; action: "approve" | "reject" | "withdraw"; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const [note, setNote] = useState("");
  const { run, busy, error } = useAction();
  const about = { title: delivery.title, target: delivery.target || t("delivery.mainBranch") };
  const words = {
    approve: { title: t("delivery.approveTitle"), ask: t("delivery.approveAsk", about), go: t("delivery.approve") },
    reject: { title: t("delivery.rejectTitle"), ask: t("delivery.rejectAsk", about), go: t("delivery.reject") },
    withdraw: { title: t("delivery.withdrawTitle"), ask: t("delivery.withdrawAsk", about), go: t("delivery.withdraw") },
  }[action];
  return (
    <Dialog title={words.title} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => post(`/api/v1/deliveries/${delivery.id}/${action}`, { note }))) {
            onDone();
            onClose();
          }
        }}
      >
        <p>{words.ask}</p>
        {action === "approve" && delivery.checks_failed > 0 && <p className="warning">{t("delivery.approveFailing", { count: delivery.checks_failed })}</p>}
        {action === "approve" && delivery.dirty && <p className="warning">{t("delivery.dirty")}</p>}
        <Field label={action === "reject" ? t("delivery.whyNot") : t("delivery.note")}>
          <TextInput value={note} onChange={setNote} autoFocus required={action === "reject"} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind={action === "approve" ? "primary" : "danger"} disabled={busy}>
            {words.go}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function DeliveryPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<Delivery>(`/api/v1/deliveries/${id}`), [id], 4000);
  const [deciding, setDeciding] = useState<"approve" | "reject" | "withdraw" | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  if (!loaded.data) return <Loading of={loaded} />;
  const delivery = loaded.data;
  // The story is the turns that changed something or say what they were
  // for; those that only asked a question are kept out of its way.
  const tells = (turn: Delivery["turns"][number]) => turn.files > 0 || turn.title !== "" || turn.reverted;
  const told = delivery.turns.filter(tells);
  const quiet = delivery.turns.filter((turn) => !tells(turn));
  const storyLine = (turn: Delivery["turns"][number]) => (
    <li key={turn.id}>
      <Link to={`/turn/${turn.id}`}>{turnTitle(t, turn)}</Link> {turn.category && <span className="badge">{label(t, "turn.category", turn.category)}</span>} <OutcomeBadge turn={turn} />{" "}
      <VerifiedBadge turn={{ verified: turn.verified, changed: turn.files > 0 }} /> <RiskTags tags={turn.risk} />
      <span className="hint"> {turn.files > 0 ? t("turn.changed", { files: turn.files, added: turn.added, removed: turn.removed }) : t("turn.changedNothing")}</span>
    </li>
  );
  return (
    <div className="delivery">
      <div className="actions spread">
        <h1>
          {delivery.title} <DeliveryState state={delivery.state} />
        </h1>
        <div className="actions wrap">
          {delivery.can.withdraw && <Button onClick={() => setDeciding("withdraw")}>{t("delivery.withdraw")}</Button>}
          {delivery.can.reject && (
            <Button kind="danger" onClick={() => setDeciding("reject")}>
              {t("delivery.reject")}
            </Button>
          )}
          {delivery.can.approve && (
            <Button kind="primary" onClick={() => setDeciding("approve")}>
              {t("delivery.approve")}
            </Button>
          )}
        </div>
      </div>
      <p className="hint">
        {delivery.by} · <Link to={`/session/${delivery.session.id}`}>{delivery.session.name}</Link> · <Link to={`/node/${delivery.node.id}/delivery`}>{delivery.node.name}</Link>
        {delivery.target && (
          <>
            {" "}
            · {t("delivery.into")} <code>{delivery.target}</code>
          </>
        )}{" "}
        · <Time at={delivery.created_at} />
      </p>
      {delivery.description && <p className="purpose">{delivery.description}</p>}
      {delivery.work_items.length > 0 && (
        <p className="hint">
          {t("delivery.for")}{" "}
          {delivery.work_items.map((item) => (
            <Link key={item.id} to={`/work/${item.id}`}>
              {item.title}
            </Link>
          ))}
        </p>
      )}
      {delivery.state === "checking" && <p className="hint">{t("delivery.isChecking")}</p>}
      {delivery.state === "merging" && <p className="hint">{t("delivery.isMerging", { name: delivery.decided_by ?? "" })}</p>}
      {delivery.state === "waiting" && !delivery.can.approve && <p className="hint">{delivery.mine && !delivery.own_approval ? t("delivery.notOwn") : t("delivery.waitsForSomeone")}</p>}
      {delivery.error && (
        <p className="error" data-testid="delivery-error">
          {delivery.error}
        </p>
      )}
      {delivery.conflicts.length > 0 && (
        <p className="error">
          {t("delivery.conflicts")} <code>{delivery.conflicts.join(", ")}</code>
        </p>
      )}
      {delivery.dirty && delivery.state !== "merged" && <p className="warning">{t("delivery.dirty")}</p>}
      {delivery.decided_by && delivery.state !== "merging" && (
        <p className="hint">
          {label(t, "delivery.decided", delivery.state)} {delivery.decided_by} · <Time at={delivery.decided_at} />
          {delivery.note ? ` — ${delivery.note}` : ""}
        </p>
      )}
      {delivery.state === "merged" && (
        <p className="ok" data-testid="delivery-merged">
          {t("delivery.merged", { target: delivery.target })} <code>{delivery.merged_commit.slice(0, 12)}</code> · <Time at={delivery.merged_at} />
        </p>
      )}

      <Review delivery={delivery} onChanged={loaded.reload} />

      <section className="card">
        <h2>{t("delivery.story")}</h2>
        {delivery.turns.length === 0 ? (
          <p className="muted">{t("delivery.noTurns")}</p>
        ) : (
          <>
            <ol className="story">{told.map(storyLine)}</ol>
            {quiet.length > 0 && (
              <details>
                <summary>{t("delivery.quietTurns", { count: quiet.length })}</summary>
                <ol className="story">{quiet.map(storyLine)}</ol>
              </details>
            )}
          </>
        )}
      </section>

      <section className="card">
        <h2>{t("delivery.checks")}</h2>
        {delivery.checks.length === 0 ? (
          <p className="muted">{t("delivery.noChecksDefined")}</p>
        ) : (
          <>
            <p className="hint">{delivery.required ? t("delivery.mustPass") : t("delivery.mayFail")}</p>
            <ul className="plain checks-run">
              {delivery.checks.map((check) => {
                const result = delivery.results.find((candidate) => candidate.name === check.name);
                return (
                  <li key={check.name} data-testid="check">
                    <span className={`badge verified-${result ? (result.ok ? "passed" : "failed") : "none"}`}>
                      {result ? (result.ok ? t("turn.verified.passed") : t("turn.verified.failed")) : t("delivery.notRun")}
                    </span>{" "}
                    <strong>{check.name}</strong> <code>{check.command}</code>
                    {result && (
                      <>
                        {" "}
                        <span className="hint">{result.millis < 1000 ? `${result.millis} ms` : `${Math.round(result.millis / 1000)} s`}</span>{" "}
                        {delivery.can_read && result.output && (
                          <button type="button" className="linklike" onClick={() => setShown(shown === check.name ? null : check.name)}>
                            {shown === check.name ? t("delivery.hideOutput") : t("delivery.showOutput")}
                          </button>
                        )}
                        {shown === check.name && <pre className="output">{result.output}</pre>}
                      </>
                    )}
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </section>

      <section className="card">
        <h2>{t("delivery.change")}</h2>
        {delivery.file_list.length === 0 ? (
          <p className="muted">{delivery.state === "checking" ? t("delivery.isChecking") : t("delivery.noChange")}</p>
        ) : (
          <>
            <p className="hint">{t("turn.changed", { files: delivery.files, added: delivery.added, removed: delivery.removed })}</p>
            <ul className="plain files">
              {delivery.file_list.map((file) => (
                <li key={file.path}>
                  <span className={`badge file-${file.status}`}>{label(t, "turn.file", file.status)}</span> <code>{file.path}</code>{" "}
                  <span className="hint">{file.binary ? t("turn.binary") : `+${file.added} −${file.removed}`}</span>
                </li>
              ))}
            </ul>
            {delivery.content_expired_at ? (
              <p className="hint">
                {t("turn.contentExpired")} <Time at={delivery.content_expired_at} />
              </p>
            ) : delivery.can_read ? (
              <Patch text={delivery.patch ?? ""} truncated={delivery.patch_truncated} />
            ) : (
              <p className="hint">{t("turn.notReadable")}</p>
            )}
          </>
        )}
      </section>
      {deciding && <Decide delivery={delivery} action={deciding} onClose={() => setDeciding(null)} onDone={loaded.reload} />}
    </div>
  );
}

// ── how deliveries on a node are checked ────────────────────────────────

interface Definition {
  target: string;
  checks: { name: string; command: string; timeout_seconds: number }[];
  required: boolean;
  own_approval: boolean;
}

const NO_DEFINITION: Definition = { target: "", checks: [], required: false, own_approval: false };

function DefinitionEditor({ node, own, onClose, onSaved }: { node: string; own: Definition | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const [draft, setDraft] = useState<Definition>(own ?? NO_DEFINITION);
  // One check a line: a name, a colon, the command.
  const [checks, setChecks] = useState((own?.checks ?? []).map((check) => `${check.name}: ${check.command}`).join("\n"));
  const { run, busy, error } = useAction();
  const parsed = checks
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
    .map((line) => {
      const at = line.indexOf(":");
      return at > 0 ? { name: line.slice(0, at).trim(), command: line.slice(at + 1).trim(), timeout_seconds: 0 } : { name: line, command: "", timeout_seconds: 0 };
    });
  return (
    <Dialog title={t("delivery.defineTitle")} onClose={onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => put(`/api/v1/nodes/${node}/delivery-definition`, { ...draft, checks: parsed }))) {
            onSaved();
            onClose();
          }
        }}
      >
        <Field label={t("delivery.target")} hint={t("delivery.targetHint")}>
          <TextInput value={draft.target} onChange={(target) => setDraft({ ...draft, target })} />
        </Field>
        <Field label={t("delivery.checkLines")} hint={t("delivery.checkLinesHint")}>
          <textarea value={checks} onChange={(event) => setChecks(event.target.value)} rows={6} spellCheck={false} data-testid="delivery-checks" />
        </Field>
        <label>
          <input type="checkbox" checked={draft.required} onChange={(event) => setDraft({ ...draft, required: event.target.checked })} /> {t("delivery.required")}
        </label>
        <label>
          <input type="checkbox" checked={draft.own_approval} onChange={(event) => setDraft({ ...draft, own_approval: event.target.checked })} /> {t("delivery.ownApproval")}
        </label>
        <p className="hint">{t("delivery.ownApprovalHint")}</p>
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

export function DeliveryTab({ node, nodeName }: { node: { id: string; name?: string }; nodeName: (id: string) => string }) {
  const { t } = useI18n();
  const definition = useLoad(() => get<{ own: Definition | null; effective: { node_id: string; definition: Definition } | null; can_manage: boolean }>(`/api/v1/nodes/${node.id}/delivery-definition`), [node.id]);
  const list = usePoll(() => get<{ deliveries: DeliveryRow[] }>(`/api/v1/deliveries?node=${node.id}`), [node.id], 6000);
  const [editing, setEditing] = useState(false);
  const { run, error } = useAction();
  const effective = definition.data?.effective;
  return (
    <>
      <section className="card">
        <div className="actions spread">
          <h2>{t("delivery.howChecked")}</h2>
          {definition.data?.can_manage && (
            <div className="actions wrap">
              {definition.data.own && (
                <ConfirmButton
                  title={t("delivery.removeDefinition")}
                  message={t("delivery.removeDefinitionAsk")}
                  confirmLabel={t("common.remove")}
                  kind="danger"
                  action={() => run(() => del(`/api/v1/nodes/${node.id}/delivery-definition`).then(definition.reload))}
                >
                  {t("common.remove")}
                </ConfirmButton>
              )}
              <Button onClick={() => setEditing(true)}>{definition.data.own ? t("delivery.editDefinition") : t("delivery.define")}</Button>
            </div>
          )}
        </div>
        <ErrorText error={error} />
        {!definition.data ? (
          <Loading of={definition} />
        ) : !effective ? (
          <p className="muted">{t("delivery.undefined")}</p>
        ) : (
          <>
            {effective.node_id !== node.id && <p className="hint">{t("delivery.definedAbove", { name: nodeName(effective.node_id) })}</p>}
            <ul className="plain">
              <li>{effective.definition.target ? t("delivery.goesTo", { branch: effective.definition.target }) : t("delivery.goesToDefault")}</li>
              {effective.definition.checks.map((check) => (
                <li key={check.name}>
                  <strong>{check.name}</strong> <code>{check.command}</code>
                </li>
              ))}
              {effective.definition.checks.length === 0 && <li className="muted">{t("delivery.noChecksDefined")}</li>}
              <li>{effective.definition.required ? t("delivery.mustPass") : t("delivery.mayFail")}</li>
              <li>{effective.definition.own_approval ? t("delivery.ownAllowed") : t("delivery.ownNotAllowed")}</li>
            </ul>
          </>
        )}
      </section>
      <section className="card">
        <h2>{t("delivery.onNode")}</h2>
        {list.data ? <DeliveryTable deliveries={list.data.deliveries} showNode={false} /> : <Loading of={list} />}
      </section>
      {editing && <DefinitionEditor node={node.id} own={definition.data?.own ?? null} onClose={() => setEditing(false)} onSaved={definition.reload} />}
    </>
  );
}

// ── what went out between two versions ──────────────────────────────────

interface Between {
  by_commit: boolean;
  deliveries: {
    id: string;
    title: string;
    by: string;
    approved_by: string | null;
    merged_at: string | null;
    files: number;
    added: number;
    removed: number;
    turns: { id: string; number: number; title: string; outcome: "done" | "failed" | "interrupted"; reverted: boolean; risk: string[] }[];
  }[];
}

/** On a node that is deployed: the deliveries between two of its versions, each with its turns. */
export function VersionChanges({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const deploy = useLoad(() => get<{ deployments: { kind: string; version: string; created_at: string }[] }>(`/api/v1/nodes/${node.id}/deploy`), [node.id]);
  // Each version once, the newest first.
  const versions = [...new Set((deploy.data?.deployments ?? []).filter((deployment) => deployment.kind === "deploy").map((deployment) => deployment.version))];
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [asked, setAsked] = useState<{ from: string; to: string } | null>(null);
  const between = useLoad(
    () => (asked ? get<Between>(`/api/v1/nodes/${node.id}/deploy/changes?from=${encodeURIComponent(asked.from)}&to=${encodeURIComponent(asked.to)}`) : Promise.resolve(null)),
    [asked?.from, asked?.to, node.id],
  );
  if (versions.length < 2) return null;
  const earlier = from || versions[1]!;
  const later = to || versions[0]!;
  const options = versions.map((version) => ({ value: version, label: version }));
  return (
    <section className="card">
      <h2>{t("versions.title")}</h2>
      <p className="hint">{t("versions.intro")}</p>
      <form
        className="row"
        onSubmit={(event) => {
          event.preventDefault();
          setAsked({ from: earlier, to: later });
        }}
      >
        <Field label={t("versions.from")}>
          <Select value={earlier} onChange={setFrom} options={options} />
        </Field>
        <Field label={t("versions.to")}>
          <Select value={later} onChange={setTo} options={options} />
        </Field>
        <Button type="submit" kind="primary">
          {t("versions.look")}
        </Button>
      </form>
      {asked && <Loading of={between} />}
      {asked && between.data && (
        <>
          <p className="hint">
            {between.data.by_commit ? t("versions.byCommit") : t("versions.byTime")} <ReleaseNotes node={node.id} from={asked.from} to={asked.to} />
          </p>
          {between.data.deliveries.length === 0 ? (
            <p className="muted">{t("versions.none")}</p>
          ) : (
            <ul className="plain">
              {between.data.deliveries.map((delivery) => (
                <li key={delivery.id}>
                  <Link to={`/delivery/${delivery.id}`}>{delivery.title}</Link>{" "}
                  <span className="hint">
                    {delivery.by} · {t("turn.changed", { files: delivery.files, added: delivery.added, removed: delivery.removed })} · <Time at={delivery.merged_at} />
                  </span>
                  <ol className="story">
                    {delivery.turns.map((turn) => (
                      <li key={turn.id}>
                        <Link to={`/turn/${turn.id}`}>{turnTitle(t, turn)}</Link> <OutcomeBadge turn={turn} /> <RiskTags tags={turn.risk} />
                      </li>
                    ))}
                  </ol>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}

// ── work items ──────────────────────────────────────────────────────────

interface WorkItem {
  id: string;
  title: string;
  description: string;
  status: string;
  owner: { id: string; username: string; display_name: string } | null;
  mine: boolean;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  links: { kind: string; id: string; name: string | null; state?: string | null; node_name?: string | null }[];
  hidden_links: number;
}

const STATUSES = ["open", "in_progress", "done", "dropped"];

function NewWorkItem({ onClose, onMade }: { onClose: () => void; onMade: (id: string) => void }) {
  const { t } = useI18n();
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [node, setNode] = useState("");
  const { run, busy, error } = useAction();
  const nodes = (tree.data?.nodes ?? []).filter((candidate) => !candidate.placeholder);
  const about = node || tree.data?.root || "";
  return (
    <Dialog title={t("work.new")} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          let made: { id: string } | undefined;
          if (await run(async () => (made = await post<{ id: string }>("/api/v1/work-items", { title, description, node: about }))) && made) onMade(made.id);
        }}
      >
        <Field label={t("work.titleLabel")} hint={t("work.titleHint")}>
          <TextInput value={title} onChange={setTitle} required autoFocus />
        </Field>
        <Field label={t("work.description")}>
          <textarea value={description} onChange={(event) => setDescription(event.target.value)} rows={3} />
        </Field>
        <Field label={t("work.about")} hint={t("work.aboutHint")}>
          <Select value={about} onChange={setNode} options={nodes.map((candidate) => ({ value: candidate.id, label: candidate.name ?? "" }))} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy || !about}>
            {t("work.make")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function WorkPage() {
  const { t } = useI18n();
  const [show, setShow] = useState("open");
  const [mine, setMine] = useState(false);
  const [making, setMaking] = useState(false);
  const list = usePoll(() => get<{ work_items: WorkItem[] }>(`/api/v1/work-items?show=${show}&mine=${mine}`), [show, mine], 10000);
  return (
    <>
      <div className="actions spread">
        <h1>{t("work.title")}</h1>
        <Button kind="primary" onClick={() => setMaking(true)}>
          {t("work.new")}
        </Button>
      </div>
      <p className="hint">{t("work.intro")}</p>
      <section className="card">
        <div className="actions wrap">
          <Select
            value={show}
            onChange={setShow}
            options={[
              { value: "open", label: t("work.showOpen") },
              { value: "all", label: t("work.showAll") },
            ]}
          />
          <label>
            <input type="checkbox" checked={mine} onChange={(event) => setMine(event.target.checked)} /> {t("work.mine")}
          </label>
        </div>
        {!list.data ? (
          <Loading of={list} />
        ) : list.data.work_items.length === 0 ? (
          <p className="muted">{t("work.none")}</p>
        ) : (
          <table data-testid="work-items">
            <thead>
              <tr>
                <th>{t("work.titleLabel")}</th>
                <th>{t("work.status")}</th>
                <th>{t("work.owner")}</th>
                <th>{t("work.belongs")}</th>
                <th>{t("work.updated")}</th>
              </tr>
            </thead>
            <tbody>
              {list.data.work_items.map((item) => (
                <tr key={item.id}>
                  <td>
                    <Link to={`/work/${item.id}`}>{item.title}</Link>
                  </td>
                  <td>
                    <span className={`badge work-${item.status}`}>{label(t, "work.status", item.status)}</span>
                  </td>
                  <td>{item.owner?.display_name ?? <span className="muted">{t("work.nobody")}</span>}</td>
                  <td>{t("work.linkCount", { count: item.links.length })}</td>
                  <td>
                    <Time at={item.updated_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {making && (
        <NewWorkItem
          onClose={() => setMaking(false)}
          onMade={(id) => {
            setMaking(false);
            navigate(`/work/${id}`);
          }}
        />
      )}
    </>
  );
}

const LINK_TO: Record<string, (id: string) => string> = {
  node: (id) => `/node/${id}`,
  session: (id) => `/session/${id}`,
  delivery: (id) => `/delivery/${id}`,
  deployment: () => "",
};

export function WorkItemPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<WorkItem>(`/api/v1/work-items/${id}`), [id], 8000);
  const subjects = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const { run, busy, error } = useAction();
  const [editing, setEditing] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  if (!loaded.data) return <Loading of={loaded} />;
  const item = loaded.data;
  const change = (body: Record<string, unknown>) => run(() => patch(`/api/v1/work-items/${id}`, body).then(loaded.reload));
  const accounts = (subjects.data?.accounts ?? []).filter((account) => account.status === "active");
  return (
    <div className="narrow">
      <div className="actions spread">
        <h1>
          {item.title} <span className={`badge work-${item.status}`}>{label(t, "work.status", item.status)}</span>
        </h1>
        <Button
          onClick={() => {
            setTitle(item.title);
            setDescription(item.description);
            setEditing(true);
          }}
        >
          {t("work.edit")}
        </Button>
      </div>
      {item.description && <p className="purpose">{item.description}</p>}
      <section className="card">
        <div className="grid">
          <Field label={t("work.status")}>
            <Select value={item.status} onChange={(status) => change({ status })} options={STATUSES.map((value) => ({ value, label: label(t, "work.status", value) }))} disabled={busy} />
          </Field>
          <Field label={t("work.owner")}>
            <Select
              value={item.owner?.id ?? ""}
              onChange={(owner) => change({ owner: owner === "" ? null : owner })}
              options={[{ value: "", label: t("work.nobody") }, ...accounts.map((account) => ({ value: account.id, label: account.display_name }))]}
              disabled={busy}
            />
          </Field>
        </div>
        <ErrorText error={error} />
        <p className="hint">
          {t("work.updated")} <Time at={item.updated_at} />
          {item.closed_at && (
            <>
              {" "}
              · {t("work.closed")} <Time at={item.closed_at} />
            </>
          )}
        </p>
      </section>
      <section className="card">
        <h2>{t("work.belongs")}</h2>
        <ul className="plain" data-testid="work-links">
          {item.links.map((link) => (
            <li key={`${link.kind}-${link.id}`}>
              <span className="node-type">{label(t, "work.kind", link.kind)}</span>{" "}
              {LINK_TO[link.kind]?.(link.id) ? <Link to={LINK_TO[link.kind]!(link.id)}>{link.name ?? link.id}</Link> : <span>{link.node_name ? `${link.node_name}: ${link.name}` : link.name}</span>}{" "}
              {link.state && <span className="badge">{link.kind === "session" ? label(t, "session.state", link.state) : link.kind === "delivery" ? label(t, "delivery.state", link.state) : label(t, "deploy.state", link.state)}</span>}{" "}
              <button type="button" className="linklike" onClick={() => run(() => del(`/api/v1/work-items/${id}/links/${link.kind}/${link.id}`).then(loaded.reload))}>
                {t("work.unlink")}
              </button>
            </li>
          ))}
        </ul>
        {item.hidden_links > 0 && <p className="hint">{t("work.hiddenLinks", { count: item.hidden_links })}</p>}
        <p className="hint">{t("work.linkHint")}</p>
      </section>
      <section className="card">
        <h2>{t("work.timeline")}</h2>
        <Timeline workItem={id} showNode compact />
      </section>
      {editing && (
        <Dialog title={t("work.edit")} onClose={() => setEditing(false)}>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (await change({ title, description })) setEditing(false);
            }}
          >
            <Field label={t("work.titleLabel")}>
              <TextInput value={title} onChange={setTitle} required autoFocus />
            </Field>
            <Field label={t("work.description")}>
              <textarea value={description} onChange={(event) => setDescription(event.target.value)} rows={4} />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button onClick={() => setEditing(false)}>{t("common.cancel")}</Button>
              <Button type="submit" kind="primary" disabled={busy}>
                {t("common.save")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </div>
  );
}

/** Links what is shown on a page — a session, a delivery — to a work item. */
export function LinkToWork({ kind, id, onLinked }: { kind: "session" | "delivery" | "node"; id: string; onLinked: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const list = useLoad(() => (open ? get<{ work_items: WorkItem[] }>("/api/v1/work-items") : Promise.resolve(null)), [open]);
  const [item, setItem] = useState("");
  const { run, busy, error } = useAction();
  const items = list.data?.work_items ?? [];
  const chosen = item || items[0]?.id || "";
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t("work.linkThis")}</Button>
      {open && (
        <Dialog title={t("work.linkThis")} onClose={() => setOpen(false)}>
          {items.length === 0 ? (
            <>
              <p>{list.loading ? t("common.loading") : t("work.noneToLink")}</p>
              <div className="actions">
                <Link to="/work">{t("work.title")}</Link>
                <Button onClick={() => setOpen(false)}>{t("common.close")}</Button>
              </div>
            </>
          ) : (
            <form
              onSubmit={async (event) => {
                event.preventDefault();
                if (await run(() => post(`/api/v1/work-items/${chosen}/links`, { kind, id }))) {
                  setOpen(false);
                  onLinked();
                }
              }}
            >
              <Field label={t("work.titleLabel")}>
                <Select value={chosen} onChange={setItem} options={items.map((candidate) => ({ value: candidate.id, label: candidate.title }))} />
              </Field>
              <ErrorText error={error} />
              <div className="actions">
                <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
                <Button type="submit" kind="primary" disabled={busy}>
                  {t("work.link")}
                </Button>
              </div>
            </form>
          )}
        </Dialog>
      )}
    </>
  );
}
