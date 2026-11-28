// The timeline: what was done, turn by turn, and around it what else
// happened to a node; one turn in full; and looking for a command or a file.
import { useEffect, useState } from "react";

import { type EventRow, get, post } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, Time, useAction, useLoad, usePoll } from "../ui";
import { TurnMemory } from "./memory";

export interface TurnRow {
  kind: "turn";
  id: string;
  at: string;
  session: { id: string; name: string };
  node: { id: string; name: string };
  owner: { id: string; name: string };
  mine: boolean;
  number: number;
  started_at: string;
  ended_at: string;
  seconds: number;
  outcome: "done" | "failed" | "interrupted";
  reverted: boolean;
  title: string;
  category: string;
  runtime: string;
  model: string;
  files: number;
  added: number;
  removed: number;
  steps: number;
  risk: string[];
  verified: "passed" | "failed" | "none";
  commit: string;
  changed: boolean;
  delivery_id: string | null;
  can_read: boolean;
  prompt: string | null;
  suspected: string[];
}

interface Step {
  n: number;
  kind: string;
  tool: string;
  target: string;
  ok: boolean | null;
  exit_code: number | null;
  at: string | null;
  millis: number | null;
  output: string;
  truncated: boolean;
  verifies: string | null;
  asked: string;
  unfinished: boolean;
}

interface Turn extends TurnRow {
  file_list: { path: string; status: string; added: number; removed: number; binary: boolean }[];
  files_dropped: number;
  steps_dropped: number;
  base_commit: string;
  commit_error: string;
  detail: string;
  redacted: boolean;
  reverted_by: string | null;
  reverted_at: string | null;
  revert_commit: string | null;
  verification: { step: number; kind: string; ok: boolean; command: string | null }[];
  said?: string;
  patch?: string;
  patch_truncated?: boolean;
  step_list?: Step[];
  operations: { id: string; node_name: string; capability: string; state: string; summary: string | null }[];
  memory?: { id: string; kind: string; summary: string; status: string; written: boolean }[];
  content_expired_at?: string | null;
  previous: string | null;
  next: string | null;
  delivery?: { id: string; title: string; state: string; commit: string } | null;
  undoing: { by: string; asked_at: string; pending: boolean; error: string } | null;
  can: { revert: boolean; redact: boolean };
}

type Item = TurnRow | (EventRow & { kind: "event" });

/** How long something took, in the largest unit that says it. */
export function duration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

export function RiskTags({ tags }: { tags: string[] }) {
  const { t } = useI18n();
  return (
    <>
      {tags.map((tag) => (
        <span key={tag} className={`badge ${tag === "production" || tag === "secrets" || tag === "permissions" || tag === "unreported" ? "production" : "risk"}`}>
          {label(t, "risk", tag)}
        </span>
      ))}
    </>
  );
}

export function OutcomeBadge({ turn }: { turn: Pick<TurnRow, "outcome" | "reverted"> }) {
  const { t } = useI18n();
  const state = turn.reverted ? "reverted" : turn.outcome;
  return <span className={`badge turn-${state}`}>{label(t, "turn.state", state)}</span>;
}

export function VerifiedBadge({ turn }: { turn: Pick<TurnRow, "verified" | "changed"> }) {
  const { t } = useI18n();
  // Nothing verified matters where something was changed.
  if (turn.verified === "none" && !turn.changed) return null;
  return <span className={`badge verified-${turn.verified}`}>{label(t, "turn.verified", turn.verified)}</span>;
}

/** What a turn was for: what the AI called it, or that it did not say. */
export function turnTitle(t: ReturnType<typeof useI18n>["t"], turn: Pick<TurnRow, "title" | "number">): string {
  return turn.title || t("turn.untitled", { number: turn.number });
}

/** One line of what else happened to a node. */
function eventLine(t: ReturnType<typeof useI18n>["t"], event: EventRow): string {
  const payload = event.payload as Record<string, unknown>;
  const text = (key: string) => (typeof payload[key] === "string" ? (payload[key] as string) : "");
  const what = label(t, "event", event.type);
  const about = text("title") || text("version") || text("summary") || text("name") || text("capability") || text("policy");
  return about ? `${what}: ${about}` : what;
}

export function TimelineList({ items, showNode }: { items: Item[]; showNode: boolean }) {
  const { t } = useI18n();
  const [open, setOpen] = useState<string | null>(null);
  if (items.length === 0) return <p className="muted">{t("timeline.empty")}</p>;
  return (
    <ul className="timeline">
      {items.map((item) =>
        item.kind === "turn" ? (
          <li key={item.id} className="turn" data-testid="turn-row">
            <div className="line">
              <Time at={item.at} />
              <Link to={`/turn/${item.id}`} className="what">
                {turnTitle(t, item)}
              </Link>
              {item.category && <span className="badge">{label(t, "turn.category", item.category)}</span>}
              <OutcomeBadge turn={item} />
              <VerifiedBadge turn={item} />
              <RiskTags tags={item.risk} />
              {item.suspected.length > 0 && <span className="badge production">{t("turn.suspected")}</span>}
            </div>
            <div className="hint">
              {item.owner.name} · <Link to={`/session/${item.session.id}`}>{item.session.name}</Link>
              {showNode && (
                <>
                  {" "}
                  · <Link to={`/node/${item.node.id}/activity`}>{item.node.name}</Link>
                </>
              )}{" "}
              · {item.changed ? t("turn.changed", { files: item.files, added: item.added, removed: item.removed }) : t("turn.changedNothing")} ·{" "}
              {t("turn.stepCount", { count: item.steps })} · {duration(item.seconds)}
              {item.delivery_id && (
                <>
                  {" "}
                  · <Link to={`/delivery/${item.delivery_id}`}>{t("turn.delivered")}</Link>
                </>
              )}
              {item.can_read && item.prompt && (
                <>
                  {" "}
                  ·{" "}
                  <button type="button" className="linklike" onClick={() => setOpen(open === item.id ? null : item.id)}>
                    {open === item.id ? t("turn.hidePrompt") : t("turn.showPrompt")}
                  </button>
                </>
              )}
            </div>
            {open === item.id && <pre className="output prompt">{item.prompt}</pre>}
          </li>
        ) : (
          <li key={`e${item.seq}`} className="event">
            <div className="line">
              <Time at={item.at} />
              <span className="what">{eventLine(t, item)}</span>
            </div>
            <div className="hint">
              {item.actor ?? t("timeline.system")}
              {showNode && item.node_id && (
                <>
                  {" "}
                  · <Link to={`/node/${item.node_id}/activity`}>{item.node_name ?? t("tree.hidden")}</Link>
                </>
              )}
            </div>
          </li>
        ),
      )}
    </ul>
  );
}

/** Two pages as one list, each item once. */
function together(first: Item[], older: Item[]): Item[] {
  const name = (item: Item) => (item.kind === "turn" ? item.id : `e${item.seq}`);
  const seen = new Set(first.map(name));
  return [...first, ...older.filter((item) => !seen.has(name(item)))];
}

const STATES = ["", "done", "failed", "interrupted", "reverted"];
const VERIFIED = ["", "passed", "failed", "none"];
const RISKS = ["", "production", "schema", "dependencies", "config", "permissions", "secrets", "unreported"];

interface Filters {
  changed: boolean;
  state: string;
  verified: string;
  risk: string;
  q: string;
  mine: boolean;
  related: boolean;
  byRisk: boolean;
  before: string;
}

const NO_FILTERS: Filters = { changed: false, state: "", verified: "", risk: "", q: "", mine: false, related: false, byRisk: false, before: "" };

/** The timeline of everything, of a node, of a session or of a work item, with what narrows it. */
export function Timeline(props: { node?: string; session?: string; workItem?: string; me?: string; showNode: boolean; compact?: boolean }) {
  const { t } = useI18n();
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [more, setMore] = useState<Item[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const query = () => {
    const params = new URLSearchParams();
    if (props.node) params.set("node", props.node);
    if (props.session) params.set("session", props.session);
    if (props.workItem) params.set("work_item", props.workItem);
    if (filters.changed) params.set("changed", "true");
    if (filters.state) params.set("state", filters.state);
    if (filters.verified) params.set("verified", filters.verified);
    if (filters.risk) params.set("risk", filters.risk);
    if (filters.q.trim()) params.set("q", filters.q.trim());
    if (filters.mine && props.me) params.set("owner", props.me);
    if (filters.related && props.node) params.set("related", "true");
    if (filters.byRisk) params.set("order", "risk");
    // Looking back from a moment: what happened before it.
    if (filters.before) {
      const moment = new Date(filters.before);
      if (!Number.isNaN(moment.getTime())) params.set("before", moment.toISOString());
    }
    return params;
  };
  const key = query().toString();
  const page = usePoll(() => get<{ items: Item[]; next_before: string | null }>(`/api/v1/timeline?${key}`), [key], 15000);
  // Another question: what was fetched further back answers the old one.
  useEffect(() => {
    setMore([]);
    setCursor(null);
  }, [key]);
  const older = useAction();
  const next = cursor ?? page.data?.next_before ?? null;
  const loadOlder = () =>
    older.run(async () => {
      const params = query();
      params.set("before", next ?? "");
      const reply = await get<{ items: Item[]; next_before: string | null }>(`/api/v1/timeline?${params}`);
      setMore([...more, ...reply.items]);
      setCursor(reply.next_before ?? "");
    });
  const set = (change: Partial<Filters>) => setFilters({ ...filters, ...change });
  const option = (family: string, values: string[]) => values.map((value) => ({ value, label: value ? label(t, family, value) : t("timeline.any") }));
  return (
    <>
      <div className="filters">
        <Field label={t("timeline.search")}>
          <TextInput value={filters.q} onChange={(q) => set({ q })} placeholder={t("timeline.searchHint")} />
        </Field>
        <Field label={t("timeline.state")}>
          <Select value={filters.state} onChange={(state) => set({ state })} options={option("turn.state", STATES)} />
        </Field>
        <Field label={t("timeline.verified")}>
          <Select value={filters.verified} onChange={(verified) => set({ verified })} options={option("turn.verified", VERIFIED)} />
        </Field>
        <Field label={t("timeline.risk")}>
          <Select value={filters.risk} onChange={(risk) => set({ risk })} options={option("risk", RISKS)} />
        </Field>
        {!props.compact && (
          <Field label={t("timeline.before")}>
            <input type="datetime-local" value={filters.before} onChange={(event) => set({ before: event.target.value })} />
          </Field>
        )}
      </div>
      <div className="actions wrap">
        <label>
          <input type="checkbox" checked={filters.changed} onChange={(event) => set({ changed: event.target.checked })} data-testid="timeline-changed" /> {t("timeline.changed")}
        </label>
        {props.me && !props.session && (
          <label>
            <input type="checkbox" checked={filters.mine} onChange={(event) => set({ mine: event.target.checked })} /> {t("timeline.mine")}
          </label>
        )}
        {props.node && (
          <label>
            <input type="checkbox" checked={filters.related} onChange={(event) => set({ related: event.target.checked })} data-testid="timeline-related" />{" "}
            {t("timeline.related")}
          </label>
        )}
        {!props.compact && (
          <label>
            <input type="checkbox" checked={filters.byRisk} onChange={(event) => set({ byRisk: event.target.checked })} /> {t("timeline.byRisk")}
          </label>
        )}
        {JSON.stringify(filters) !== JSON.stringify(NO_FILTERS) && <Button onClick={() => setFilters(NO_FILTERS)}>{t("timeline.clear")}</Button>}
      </div>
      {filters.related && <p className="hint">{t("timeline.relatedHint")}</p>}
      {page.data ? <TimelineList items={together(page.data.items, more)} showNode={props.showNode} /> : <Loading of={page} />}
      <ErrorText error={older.error} />
      {next && (
        <div className="actions">
          <Button onClick={loadOlder} disabled={older.busy}>
            {t("timeline.older")}
          </Button>
        </div>
      )}
    </>
  );
}

interface FoundStep {
  turn: string;
  number: number;
  title: string;
  step: number;
  kind: string;
  tool: string;
  target: string;
  ok: boolean | null;
  exit_code: number | null;
  line: string | null;
  at: string;
  session: { id: string; name: string };
  node: { id: string; name: string };
  owner: { id: string; name: string };
}

/** Who ran this command, and where; and which turns changed this file. */
export function Finder({ node }: { node?: string }) {
  const { t } = useI18n();
  const [what, setWhat] = useState("command");
  const [text, setText] = useState("");
  const [asked, setAsked] = useState<{ what: string; text: string } | null>(null);
  const scope = node ? `&node=${node}` : "";
  const steps = useLoad(
    () => (asked?.what === "command" ? get<{ steps: FoundStep[] }>(`/api/v1/turns/steps?q=${encodeURIComponent(asked.text)}${scope}`) : Promise.resolve(null)),
    [asked?.what, asked?.text, node],
  );
  const files = useLoad(
    () => (asked?.what === "file" ? get<{ changes: (TurnRow & { file: { path: string; status: string; added: number; removed: number } })[] }>(`/api/v1/turns/files?path=${encodeURIComponent(asked.text)}${scope}`) : Promise.resolve(null)),
    [asked?.what, asked?.text, node],
  );
  return (
    <section className="card">
      <h2>{t("find.title")}</h2>
      <form
        className="row"
        onSubmit={(event) => {
          event.preventDefault();
          if (text.trim().length >= 2) setAsked({ what, text: text.trim() });
        }}
      >
        <Select
          value={what}
          onChange={setWhat}
          options={[
            { value: "command", label: t("find.command") },
            { value: "file", label: t("find.file") },
          ]}
        />
        <TextInput value={text} onChange={setText} placeholder={what === "command" ? t("find.commandHint") : t("find.fileHint")} />
        <Button type="submit" kind="primary">
          {t("find.look")}
        </Button>
      </form>
      {asked?.what === "command" && <Loading of={steps} />}
      {asked?.what === "file" && <Loading of={files} />}
      {asked?.what === "command" && steps.data && (
        <>
          {steps.data.steps.length === 0 ? (
            <p className="muted">{t("find.nothing")}</p>
          ) : (
            <table className="compact" data-testid="found-steps">
              <thead>
                <tr>
                  <th>{t("find.when")}</th>
                  <th>{t("find.who")}</th>
                  <th>{t("find.where")}</th>
                  <th>{t("find.did")}</th>
                </tr>
              </thead>
              <tbody>
                {steps.data.steps.map((step) => (
                  <tr key={`${step.turn}-${step.step}`}>
                    <td>
                      <Time at={step.at} />
                    </td>
                    <td>{step.owner.name}</td>
                    <td>
                      <Link to={`/node/${step.node.id}/activity`}>{step.node.name}</Link>
                    </td>
                    <td>
                      <Link to={`/turn/${step.turn}`}>
                        <code>{step.target}</code>
                      </Link>
                      {step.ok === false && <span className="badge turn-failed">{step.exit_code !== null ? t("turn.exit", { code: step.exit_code }) : t("turn.stepFailed")}</span>}
                      {step.line && <div className="hint">{step.line}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
      {asked?.what === "file" && files.data && (
        <>
          {files.data.changes.length === 0 ? (
            <p className="muted">{t("find.nothing")}</p>
          ) : (
            <table className="compact" data-testid="found-files">
              <thead>
                <tr>
                  <th>{t("find.when")}</th>
                  <th>{t("find.who")}</th>
                  <th>{t("find.file")}</th>
                  <th>{t("find.why")}</th>
                </tr>
              </thead>
              <tbody>
                {files.data.changes.map((change) => (
                  <tr key={`${change.id}-${change.file.path}`}>
                    <td>
                      <Time at={change.at} />
                    </td>
                    <td>{change.owner.name}</td>
                    <td>
                      <code>{change.file.path}</code>{" "}
                      <span className="hint">
                        +{change.file.added} −{change.file.removed}
                      </span>
                    </td>
                    <td>
                      <Link to={`/turn/${change.id}`}>{turnTitle(t, change)}</Link> <OutcomeBadge turn={change} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}

export function TimelinePage({ me }: { me: string }) {
  const { t } = useI18n();
  return (
    <>
      <h1>{t("timeline.title")}</h1>
      <p className="hint">{t("timeline.intro")}</p>
      <section className="card">
        <Timeline me={me} showNode />
      </section>
      <Finder />
    </>
  );
}

/** A node's activity: its turns and what else was done to it, looked back on from any moment. */
export function ActivityTab({ node, me }: { node: { id: string }; me: string }) {
  const { t } = useI18n();
  return (
    <>
      <section className="card">
        <h2>{t("activity.title")}</h2>
        <p className="hint">{t("activity.intro")}</p>
        <Timeline node={node.id} me={me} showNode />
      </section>
      <Finder node={node.id} />
    </>
  );
}

// ── one turn ────────────────────────────────────────────────────────────

/** A patch with its added and removed lines told apart. */
export function Patch({ text, truncated }: { text: string; truncated?: boolean }) {
  const { t } = useI18n();
  if (!text) return <p className="muted">{t("turn.noPatch")}</p>;
  return (
    <>
      <pre className="output patch" data-testid="patch">
        {text.split("\n").map((line, index) => {
          const kind = line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff ") ? "file" : line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : "";
          return (
            <span key={index} className={kind}>
              {line}
            </span>
          );
        })}
      </pre>
      {truncated && <p className="hint">{t("turn.patchTruncated")}</p>}
    </>
  );
}

function StepMark({ step }: { step: Step }) {
  const { t } = useI18n();
  // Heard of before it ran, and not after.
  if (step.unfinished) return <span className={`badge ${step.asked === "allow" ? "turn-failed" : ""}`}>{label(t, "turn.unfinished", step.asked)}</span>;
  if (step.ok === false) return <span className="badge turn-failed">{step.exit_code !== null ? t("turn.exit", { code: step.exit_code }) : t("turn.stepFailed")}</span>;
  if (step.verifies) return <span className="badge verified-passed">{label(t, "turn.verifies", step.verifies)}</span>;
  return null;
}

function Redact({ turn, onClose, onDone }: { turn: Turn; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const [text, setText] = useState("");
  const [removed, setRemoved] = useState<number | null>(null);
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("redact.title")} onClose={onClose}>
      {removed === null ? (
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            await run(async () => {
              const reply = await post<{ removed: number }>(`/api/v1/turns/${turn.id}/redact`, { text });
              setRemoved(reply.removed);
              onDone();
            });
          }}
        >
          <p>{t("redact.intro")}</p>
          <Field label={t("redact.text")} hint={t("redact.textHint")}>
            <TextInput value={text} onChange={setText} required autoFocus />
          </Field>
          <p className="warning">{t("redact.rotate")}</p>
          <ErrorText error={error} />
          <div className="actions">
            <Button onClick={onClose}>{t("common.cancel")}</Button>
            <Button type="submit" kind="danger" disabled={busy || text.trim().length < 4}>
              {t("redact.remove")}
            </Button>
          </div>
        </form>
      ) : (
        <>
          <p>{t("redact.done", { count: removed })}</p>
          <div className="actions">
            <Button onClick={onClose}>{t("common.close")}</Button>
          </div>
        </>
      )}
    </Dialog>
  );
}

export function TurnPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<Turn>(`/api/v1/turns/${id}`), [id], 5000);
  const [selected, setSelected] = useState<number | "change">("change");
  const [redacting, setRedacting] = useState(false);
  if (!loaded.data) return <Loading of={loaded} />;
  const turn = loaded.data;
  const steps = turn.step_list ?? [];
  const step = typeof selected === "number" ? steps.find((candidate) => candidate.n === selected) : undefined;
  // Files grouped by where they lie: the first part of the path.
  const groups = new Map<string, Turn["file_list"]>();
  for (const file of turn.file_list) {
    const group = file.path.includes("/") ? file.path.slice(0, file.path.indexOf("/")) : ".";
    groups.set(group, [...(groups.get(group) ?? []), file]);
  }
  return (
    <div className="turn-page">
      <div className="actions spread">
        <h1>
          {turnTitle(t, turn)} <OutcomeBadge turn={turn} />
        </h1>
        <div className="actions wrap">
          {turn.previous && <Link to={`/turn/${turn.previous}`}>{t("turn.previous")}</Link>}
          {turn.next && <Link to={`/turn/${turn.next}`}>{t("turn.next")}</Link>}
          {turn.can.redact && <Button onClick={() => setRedacting(true)}>{t("redact.open")}</Button>}
          {turn.can.revert && (
            <ConfirmButton
              kind="danger"
              title={t("turn.revertTitle")}
              message={t("turn.revertAsk", { name: turnTitle(t, turn) })}
              confirmLabel={t("turn.revert")}
              action={() => post(`/api/v1/turns/${turn.id}/revert`).then(loaded.reload)}
            >
              {t("turn.revert")}
            </ConfirmButton>
          )}
        </div>
      </div>
      <p className="hint">
        {t("turn.numbered", { number: turn.number })} · <Link to={`/session/${turn.session.id}`}>{turn.session.name}</Link> ·{" "}
        <Link to={`/node/${turn.node.id}/activity`}>{turn.node.name}</Link> · {turn.owner.name} · <Time at={turn.started_at} /> · {duration(turn.seconds)} · {turn.runtime}
        {turn.model ? ` (${turn.model})` : ""}
        {turn.category && (
          <>
            {" "}
            · <span className="badge">{label(t, "turn.category", turn.category)}</span>
          </>
        )}
      </p>
      <p>
        <RiskTags tags={turn.risk} /> <VerifiedBadge turn={turn} />
        {turn.suspected.length > 0 && <span className="badge production">{t("turn.suspectedKinds", { kinds: turn.suspected.map((kind) => label(t, "suspected", kind)).join(", ") })}</span>}
        {turn.redacted && <span className="badge">{t("turn.redacted")}</span>}
      </p>
      {turn.content_expired_at && (
        <p className="hint" data-testid="content-expired">
          {t("turn.contentExpired")} <Time at={turn.content_expired_at} />
        </p>
      )}
      {turn.outcome === "failed" && turn.detail && <p className="error">{turn.detail}</p>}
      {turn.reverted && (
        <p className="warning">
          {t("turn.revertedBy", { name: turn.reverted_by ?? "" })} <Time at={turn.reverted_at} />
          {turn.revert_commit && (
            <>
              {" "}
              · <code>{turn.revert_commit.slice(0, 12)}</code>
            </>
          )}
        </p>
      )}
      {turn.undoing?.pending && <p className="hint">{t("turn.undoing", { name: turn.undoing.by })}</p>}
      {turn.undoing && !turn.undoing.pending && turn.undoing.error && !turn.reverted && (
        <p className="error" data-testid="revert-error">
          {t("turn.revertFailed")} {turn.undoing.error}
        </p>
      )}
      {turn.can_read ? (
        <section className="card">
          <h2>{t("turn.prompt")}</h2>
          <pre className="output prompt" data-testid="turn-prompt">
            {turn.prompt}
          </pre>
          {turn.said && (
            <>
              <h3>{t("turn.said")}</h3>
              <pre className="output">{turn.said}</pre>
            </>
          )}
        </section>
      ) : (
        <p className="hint">{t("turn.notReadable")}</p>
      )}
      <div className="turn-body">
        <section className="card steps">
          <h2>{t("turn.steps")}</h2>
          <ol>
            <li>
              <button type="button" className={selected === "change" ? "step current" : "step"} onClick={() => setSelected("change")}>
                <span className="node-type">{t("turn.theChange")}</span>{" "}
                {turn.changed ? t("turn.changed", { files: turn.files, added: turn.added, removed: turn.removed }) : t("turn.changedNothing")}
              </button>
            </li>
            {steps.map((candidate) => (
              <li key={candidate.n}>
                <button type="button" className={selected === candidate.n ? "step current" : "step"} onClick={() => setSelected(candidate.n)} data-testid="turn-step">
                  <span className="node-type">{label(t, "turn.step", candidate.kind)}</span> <code>{candidate.target || candidate.tool}</code> <StepMark step={candidate} />
                </button>
              </li>
            ))}
          </ol>
          {turn.steps_dropped > 0 && <p className="hint">{t("turn.stepsDropped", { count: turn.steps_dropped })}</p>}
          {!turn.can_read && turn.steps > 0 && <p className="hint">{t("turn.stepsHidden", { count: turn.steps })}</p>}
        </section>
        <section className="card detail">
          {step ? (
            <>
              <h2>
                {label(t, "turn.step", step.kind)} <StepMark step={step} />
              </h2>
              <p className="hint">
                {step.tool}
                {step.millis !== null && ` · ${step.millis < 1000 ? `${step.millis} ms` : duration(Math.round(step.millis / 1000))}`}
                {step.at && (
                  <>
                    {" "}
                    · <Time at={step.at} />
                  </>
                )}
              </p>
              <pre className="output">{step.target}</pre>
              {step.asked && (
                <p className="hint" data-testid="step-asked">
                  {label(t, "turn.asked", step.asked)} {step.unfinished ? label(t, "turn.unfinishedHint", step.asked) : ""}
                </p>
              )}
              {step.output ? (
                <>
                  <h3>{t("turn.output")}</h3>
                  <pre className="output" data-testid="step-output">
                    {step.output}
                  </pre>
                  {step.truncated && <p className="hint">{t("turn.outputTruncated")}</p>}
                </>
              ) : (
                <p className="muted">{t("turn.noOutput")}</p>
              )}
            </>
          ) : (
            <>
              <h2>{t("turn.theChange")}</h2>
              {turn.commit_error && <p className="error">{t("turn.commitError", { reason: turn.commit_error })}</p>}
              {turn.changed && (
                <p className="hint">
                  <code>{turn.base_commit.slice(0, 12)}</code> → <code>{turn.commit.slice(0, 12)}</code>
                </p>
              )}
              {[...groups.entries()].map(([group, files]) => (
                <div key={group}>
                  <h3>{group === "." ? t("turn.topLevel") : `${group}/`}</h3>
                  <ul className="plain files">
                    {files.map((file) => (
                      <li key={file.path}>
                        <span className={`badge file-${file.status}`}>{label(t, "turn.file", file.status)}</span> <code>{file.path}</code>{" "}
                        <span className="hint">{file.binary ? t("turn.binary") : `+${file.added} −${file.removed}`}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
              {turn.files_dropped > 0 && <p className="hint">{t("turn.filesDropped", { count: turn.files_dropped })}</p>}
              {turn.can_read && turn.changed && <Patch text={turn.patch ?? ""} truncated={turn.patch_truncated} />}
            </>
          )}
        </section>
      </div>
      <section className="card">
        <h2>{t("turn.verification")}</h2>
        {turn.verification.length === 0 ? (
          <p className={turn.changed ? "warning" : "muted"} data-testid="unverified">
            {turn.changed ? t("turn.unverified") : t("turn.nothingToVerify")}
          </p>
        ) : (
          <ul className="plain">
            {turn.verification.map((check) => (
              <li key={check.step}>
                <span className={`badge verified-${check.ok ? "passed" : "failed"}`}>{check.ok ? t("turn.verified.passed") : t("turn.verified.failed")}</span> {label(t, "turn.verifies", check.kind)}
                {check.command && (
                  <>
                    {" "}
                    <code>{check.command}</code>
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="card">
        <h2>{t("turn.relations")}</h2>
        <ul className="plain">
          <li>
            {turn.delivery ? (
              <>
                {t("turn.inDelivery")} <Link to={`/delivery/${turn.delivery.id}`}>{turn.delivery.title}</Link> <span className="badge">{label(t, "delivery.state", turn.delivery.state)}</span>
              </>
            ) : turn.changed ? (
              t("turn.notDelivered")
            ) : (
              t("turn.nothingToDeliver")
            )}
          </li>
          {turn.operations.map((operation) => (
            <li key={operation.id}>
              {t("turn.operation", { node: operation.node_name })} <Link to={`/operation/${operation.id}`}>{operation.summary ?? label(t, "capability", operation.capability)}</Link>{" "}
              <span className="badge">{label(t, "op.state", operation.state)}</span>
            </li>
          ))}
          <TurnMemory entries={turn.memory ?? []} />
        </ul>
      </section>
      {redacting && <Redact turn={turn} onClose={() => setRedacting(false)} onDone={loaded.reload} />}
    </div>
  );
}

// ── in a session's page ─────────────────────────────────────────────────

export interface SessionExtras {
  work_items?: { id: string; title: string; status: string }[];
  overlaps?: { session: { id: string; name: string }; owner: string; files: number; paths: string[] }[];
  turns?: number;
  undelivered_turns?: number;
  delivery?: { id: string; state: string; title: string } | null;
  previews?: boolean;
}

function Deliver({ session, name, onClose, onDone }: { session: string; name: string; onClose: () => void; onDone: (id: string) => void }) {
  const { t } = useI18n();
  const [title, setTitle] = useState(name);
  const [description, setDescription] = useState("");
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("deliver.title")} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          let made: { id: string } | undefined;
          if (await run(async () => (made = await post<{ id: string }>(`/api/v1/sessions/${session}/deliveries`, { title, description }))) && made) onDone(made.id);
        }}
      >
        <p>{t("deliver.intro")}</p>
        <Field label={t("deliver.name")} hint={t("deliver.nameHint")}>
          <TextInput value={title} onChange={setTitle} required autoFocus />
        </Field>
        <Field label={t("deliver.description")}>
          <textarea value={description} onChange={(event) => setDescription(event.target.value)} rows={4} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("deliver.submit")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Below a session's terminal: what it is for, what waits to be merged, what it serves, and its turns. */
export function SessionWork(props: {
  session: { id: string; name: string; port_base: number | null; port_count: number | null; can: Record<string, boolean> } & SessionExtras;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const { session } = props;
  const [delivering, setDelivering] = useState(false);
  const preview = useAction();
  const [port, setPort] = useState(String(session.port_base ?? ""));
  const ports = session.port_base !== null && session.port_count !== null ? Array.from({ length: session.port_count }, (_, index) => session.port_base! + index) : [];
  const open = session.delivery && ["checking", "waiting", "merging"].includes(session.delivery.state);
  return (
    <>
      {(session.overlaps ?? []).map((overlap) => (
        <p key={overlap.session.id} className="warning" data-testid="overlap">
          {t("session.overlap", { owner: overlap.owner, count: overlap.files })} <Link to={`/session/${overlap.session.id}`}>{overlap.session.name}</Link>: <code>{overlap.paths.join(", ")}</code>
        </p>
      ))}
      <section className="card">
        <div className="actions spread">
          <h2>{t("session.work")}</h2>
          <div className="actions wrap">
            {session.can.preview && ports.length > 0 && (
              <>
                <Select value={port} onChange={setPort} options={ports.map((candidate) => ({ value: String(candidate), label: t("preview.port", { port: candidate }) }))} />
                <Button
                  disabled={preview.busy}
                  onClick={() => {
                    // Opened while the click still counts as one, so that no
                    // browser takes it for a pop-up; pointed at the preview
                    // once the server has said where it is.
                    const tab = window.open("about:blank", "_blank");
                    void preview.run(async () => {
                      try {
                        const reply = await post<{ url: string }>(`/api/v1/sessions/${session.id}/preview`, { port: Number(port) });
                        if (tab) {
                          tab.opener = null;
                          tab.location.href = reply.url;
                        } else {
                          window.location.href = reply.url;
                        }
                      } catch (caught) {
                        tab?.close();
                        throw caught;
                      }
                    });
                  }}
                >
                  {t("preview.open")}
                </Button>
              </>
            )}
            {session.can.deliver && !open && (session.undelivered_turns ?? 0) > 0 && (
              <Button kind="primary" onClick={() => setDelivering(true)}>
                {t("deliver.open")}
              </Button>
            )}
          </div>
        </div>
        <ErrorText error={preview.error} />
        {session.previews === false && session.can.attach && <p className="hint">{t("preview.off")}</p>}
        <ul className="plain">
          {(session.work_items ?? []).map((item) => (
            <li key={item.id}>
              {t("session.workItem")} <Link to={`/work/${item.id}`}>{item.title}</Link> <span className="badge">{label(t, "work.status", item.status)}</span>
            </li>
          ))}
          {session.delivery && (
            <li>
              {t("session.delivery")} <Link to={`/delivery/${session.delivery.id}`}>{session.delivery.title}</Link>{" "}
              <span className={`badge delivery-${session.delivery.state}`}>{label(t, "delivery.state", session.delivery.state)}</span>
            </li>
          )}
          <li className="hint">{t("session.turnCount", { turns: session.turns ?? 0, undelivered: session.undelivered_turns ?? 0 })}</li>
        </ul>
        <Timeline session={session.id} showNode={false} compact />
      </section>
      {delivering && (
        <Deliver
          session={session.id}
          name={session.name}
          onClose={() => setDelivering(false)}
          onDone={() => {
            setDelivering(false);
            props.onChanged();
          }}
        />
      )}
    </>
  );
}
