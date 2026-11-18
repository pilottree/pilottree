// The shared memory, the manual pages, work handed over, and reports.

import { type ReactNode, useState } from "react";
import { get, post, type Subjects } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";

export interface Entry {
  id: string;
  node: { id: string; name: string };
  kind: string;
  summary: string;
  body: string;
  paths: string[];
  commit: string;
  status: string;
  ai: boolean;
  by: string;
  session: { id: string; name: string | null } | null;
  turn: string | null;
  created_at: string;
  updated_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string;
  supersedes: string | null;
  replaced_by: string | null;
  needs_check: boolean;
  check_reason: string;
  check_turn: string | null;
  uses: number;
  mine: boolean;
  can: { approve: boolean; reject: boolean; revoke: boolean; restore: boolean; confirm: boolean; merge: boolean; stale: boolean; replace: boolean };
  used?: { how: string; ai: boolean; by: string; at: string; session: { id: string; name: string | null } | null; turn: string | null }[];
}

const KINDS = ["decision", "convention", "pitfall", "procedure", "fact"];
const STATES = ["active", "proposed", "stale", "revoked", "all"];

function StatusBadge({ entry }: { entry: Pick<Entry, "status" | "needs_check"> }) {
  const { t } = useI18n();
  return (
    <>
      <span className={`badge memory-${entry.status}`}>{label(t, "memory.status", entry.status)}</span>
      {entry.needs_check && entry.status === "active" && (
        <>
          {" "}
          <span className="badge warn">{t("memory.needsCheck")}</span>
        </>
      )}
    </>
  );
}

function EntryTable({ entries, showNode }: { entries: Entry[]; showNode: boolean }) {
  const { t } = useI18n();
  if (entries.length === 0) return <p className="muted">{t("memory.none")}</p>;
  return (
    <table data-testid="memory-entries">
      <thead>
        <tr>
          <th>{t("memory.kind")}</th>
          <th>{t("memory.summary")}</th>
          {showNode && <th>{t("memory.node")}</th>}
          <th>{t("memory.by")}</th>
          <th>{t("memory.uses")}</th>
          <th>{t("memory.updated")}</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry) => (
          <tr key={entry.id}>
            <td>
              <span className="badge">{label(t, "memory.kind", entry.kind)}</span>
            </td>
            <td>
              <Link to={`/memory/${entry.id}`}>{entry.summary}</Link> {entry.status !== "active" || entry.needs_check ? <StatusBadge entry={entry} /> : null}
            </td>
            {showNode && (
              <td>
                <Link to={`/node/${entry.node.id}/memory`}>{entry.node.name}</Link>
              </td>
            )}
            <td>
              {entry.by}
              {entry.ai && <span className="hint"> · {t("memory.byAi")}</span>}
            </td>
            <td>{entry.uses}</td>
            <td>
              <Time at={entry.updated_at} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Filters, and the entries they leave. */
function Entries({ node, above }: { node?: string; above?: boolean }) {
  const { t } = useI18n();
  const [status, setStatus] = useState("active");
  const [query, setQuery] = useState("");
  const [asked, setAsked] = useState("");
  const [check, setCheck] = useState(false);
  const path = `/api/v1/memory?status=${status}&q=${encodeURIComponent(asked)}&needs_check=${check}${node ? `&node=${node}&above=${Boolean(above)}` : ""}`;
  const list = usePoll(() => get<{ entries: Entry[] }>(path), [path], 15000);
  return (
    <>
      <form
        className="actions wrap"
        onSubmit={(event) => {
          event.preventDefault();
          setAsked(query);
        }}
      >
        <Select value={status} onChange={setStatus} options={STATES.map((state) => ({ value: state, label: label(t, "memory.status", state) }))} />
        <TextInput value={query} onChange={setQuery} placeholder={t("memory.search")} />
        <Button type="submit">{t("memory.look")}</Button>
        <label>
          <input type="checkbox" checked={check} onChange={(event) => setCheck(event.target.checked)} /> {t("memory.onlyNeedsCheck")}
        </label>
      </form>
      {!list.data ? <Loading of={list} /> : <EntryTable entries={list.data.entries} showNode={!node || Boolean(above)} />}
    </>
  );
}

export function MemoryPage() {
  const { t } = useI18n();
  return (
    <>
      <h1>{t("memory.title")}</h1>
      <p className="hint">{t("memory.intro")}</p>
      <section className="card">
        <Entries />
      </section>
    </>
  );
}

function EntryForm(props: { node: string; replaces?: Entry; onClose: () => void; onWritten: (id: string, status: string) => void }) {
  const { t } = useI18n();
  const old = props.replaces;
  const [kind, setKind] = useState(old?.kind ?? "convention");
  const [summary, setSummary] = useState(old?.summary ?? "");
  const [body, setBody] = useState(old?.body ?? "");
  const [paths, setPaths] = useState((old?.paths ?? []).join("\n"));
  const [commit, setCommit] = useState(old?.commit ?? "");
  const { run, busy, error } = useAction();
  return (
    <Dialog title={old ? t("memory.replace") : t("memory.new")} onClose={props.onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          let written: { id: string; status: string } | undefined;
          const entry = {
            kind,
            summary,
            body,
            paths: paths
              .split("\n")
              .map((path) => path.trim())
              .filter(Boolean),
            commit,
            supersedes: old?.id ?? null,
          };
          if ((await run(async () => (written = await post(`/api/v1/nodes/${props.node}/memory`, entry)))) && written) props.onWritten(written.id, written.status);
        }}
      >
        <Field label={t("memory.kind")}>
          <Select value={kind} onChange={setKind} options={KINDS.map((candidate) => ({ value: candidate, label: label(t, "memory.kind", candidate) }))} />
        </Field>
        <Field label={t("memory.summary")} hint={t("memory.summaryHint")}>
          <TextInput value={summary} onChange={setSummary} required autoFocus />
        </Field>
        <Field label={t("memory.body")} hint={t("memory.bodyHint")}>
          <textarea rows={6} value={body} onChange={(event) => setBody(event.target.value)} />
        </Field>
        <Field label={t("memory.paths")} hint={t("memory.pathsHint")}>
          <textarea rows={2} value={paths} onChange={(event) => setPaths(event.target.value)} />
        </Field>
        <Field label={t("memory.commit")}>
          <TextInput value={commit} onChange={setCommit} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={props.onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("memory.write")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Something decided about an entry, with a word on why. */
function Decide({ entry, action, kind, onDone }: { entry: Entry; action: string; kind?: "primary" | "danger"; onDone: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const { run, busy, error } = useAction();
  return (
    <>
      <Button kind={kind} onClick={() => setOpen(true)}>
        {label(t, "memory.action", action)}
      </Button>
      {open && (
        <Dialog title={label(t, "memory.action", action)} onClose={() => setOpen(false)}>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (await run(() => post(`/api/v1/memory/${entry.id}/${action}`, { note }))) {
                setOpen(false);
                onDone();
              }
            }}
          >
            <p>{label(t, "memory.actionHint", action)}</p>
            <p>
              <strong>{entry.summary}</strong>
            </p>
            <Field label={t("memory.note")}>
              <TextInput value={note} onChange={setNote} autoFocus />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
              <Button type="submit" kind={kind ?? "primary"} disabled={busy}>
                {label(t, "memory.action", action)}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}

function Merge({ entry, onDone }: { entry: Entry; onDone: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const others = useLoad(() => (open ? get<{ entries: Entry[] }>(`/api/v1/memory?status=active&node=${entry.node.id}&above=true`) : Promise.resolve(null)), [open, entry.node.id]);
  const candidates = (others.data?.entries ?? []).filter((other) => other.id !== entry.id);
  const [into, setInto] = useState("");
  const chosen = into || candidates[0]?.id || "";
  const { run, busy, error } = useAction();
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t("memory.merge")}</Button>
      {open && (
        <Dialog title={t("memory.merge")} onClose={() => setOpen(false)}>
          {candidates.length === 0 ? (
            <>
              <p>{others.loading ? t("common.loading") : t("memory.mergeNone")}</p>
              <div className="actions">
                <Button onClick={() => setOpen(false)}>{t("common.close")}</Button>
              </div>
            </>
          ) : (
            <form
              onSubmit={async (event) => {
                event.preventDefault();
                if (await run(() => post(`/api/v1/memory/${entry.id}/merge`, { into: chosen }))) {
                  setOpen(false);
                  onDone();
                }
              }}
            >
              <p>{t("memory.mergeHint")}</p>
              <Field label={t("memory.mergeInto")}>
                <Select value={chosen} onChange={setInto} options={candidates.map((other) => ({ value: other.id, label: other.summary }))} />
              </Field>
              <ErrorText error={error} />
              <div className="actions">
                <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
                <Button type="submit" kind="primary" disabled={busy}>
                  {t("memory.merge")}
                </Button>
              </div>
            </form>
          )}
        </Dialog>
      )}
    </>
  );
}

export function MemoryEntryPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = useLoad(() => get<Entry>(`/api/v1/memory/${id}`), [id]);
  const [replacing, setReplacing] = useState(false);
  if (!loaded.data) {
    return (
      <>
        <Loading of={loaded} />
        <p>
          <Link to="/memory">{t("memory.title")}</Link>
        </p>
      </>
    );
  }
  const entry = loaded.data;
  return (
    <div data-testid="memory-entry">
      <p className="hint">
        <Link to="/memory">{t("memory.title")}</Link> · <Link to={`/node/${entry.node.id}/memory`}>{entry.node.name}</Link>
      </p>
      <div className="actions spread">
        <h1>
          <span className="badge">{label(t, "memory.kind", entry.kind)}</span> {entry.summary}
        </h1>
        <div className="actions wrap">
          {entry.can.approve && <Decide entry={entry} action="approve" kind="primary" onDone={loaded.reload} />}
          {entry.can.reject && <Decide entry={entry} action="reject" onDone={loaded.reload} />}
          {entry.can.confirm && <Decide entry={entry} action="confirm" kind="primary" onDone={loaded.reload} />}
          {entry.can.replace && <Button onClick={() => setReplacing(true)}>{t("memory.replace")}</Button>}
          {entry.can.stale && <Decide entry={entry} action="stale" onDone={loaded.reload} />}
          {entry.can.merge && entry.status === "active" && <Merge entry={entry} onDone={loaded.reload} />}
          {entry.can.restore && <Decide entry={entry} action="restore" onDone={loaded.reload} />}
          {entry.can.revoke && <Decide entry={entry} action="revoke" kind="danger" onDone={loaded.reload} />}
        </div>
      </div>
      <p>
        <StatusBadge entry={entry} />{" "}
        <span className="hint">
          {t("memory.writtenBy", { name: entry.by })}
          {entry.ai && ` · ${t("memory.byAi")}`}
          {entry.session && (
            <>
              {" "}
              · <Link to={`/session/${entry.session.id}`}>{entry.session.name ?? t("memory.aSession")}</Link>
            </>
          )}
          {entry.turn && (
            <>
              {" "}
              · <Link to={`/turn/${entry.turn}`}>{t("memory.itsTurn")}</Link>
            </>
          )}{" "}
          · <Time at={entry.created_at} />
        </span>
      </p>
      {entry.status === "proposed" && <p className="warning">{t("memory.proposedNote")}</p>}
      {entry.status === "revoked" && <p className="warning">{t("memory.revokedNote")}</p>}
      {entry.status === "stale" && <p className="warning">{t("memory.staleNote", { why: entry.check_reason || "—" })}</p>}
      {entry.needs_check && entry.status === "active" && (
        <p className="warning" data-testid="memory-needs-check">
          {t("memory.needsCheckNote", { why: entry.check_reason })}{" "}
          {entry.check_turn && <Link to={`/turn/${entry.check_turn}`}>{t("memory.theTurn")}</Link>}
        </p>
      )}
      {entry.replaced_by && (
        <p className="hint">
          {t("memory.replacedBy")} <Link to={`/memory/${entry.replaced_by}`}>{t("memory.theEntry")}</Link>
        </p>
      )}
      {entry.supersedes && (
        <p className="hint">
          {t("memory.supersedes")} <Link to={`/memory/${entry.supersedes}`}>{t("memory.theEntry")}</Link>
        </p>
      )}
      <section className="card">
        {entry.body ? <pre className="prose">{entry.body}</pre> : <p className="muted">{t("memory.noBody")}</p>}
        {entry.paths.length > 0 && (
          <p>
            {t("memory.paths")}:{" "}
            {entry.paths.map((path) => (
              <code key={path} className="path">
                {path}{" "}
              </code>
            ))}
          </p>
        )}
        {entry.commit && (
          <p>
            {t("memory.commit")}: <code>{entry.commit}</code>
          </p>
        )}
        {entry.decided_by && (
          <p className="hint">
            {t("memory.decidedBy", { name: entry.decided_by })} <Time at={entry.decided_at} />
            {entry.note && ` — ${entry.note}`}
          </p>
        )}
      </section>
      <section className="card">
        <h2>{t("memory.usedTitle", { count: entry.uses })}</h2>
        <p className="hint">{t("memory.usedHint")}</p>
        {(entry.used ?? []).length === 0 ? (
          <p className="muted">{t("memory.usedNone")}</p>
        ) : (
          <table data-testid="memory-uses">
            <tbody>
              {(entry.used ?? []).map((handed, index) => (
                <tr key={index}>
                  <td>
                    <Time at={handed.at} />
                  </td>
                  <td>{label(t, "memory.how", handed.how)}</td>
                  <td>
                    {handed.by}
                    {handed.ai && <span className="hint"> · {t("memory.byAi")}</span>}
                  </td>
                  <td>{handed.session && <Link to={`/session/${handed.session.id}`}>{handed.session.name ?? t("memory.aSession")}</Link>}</td>
                  <td>{handed.turn && <Link to={`/turn/${handed.turn}`}>{t("memory.theTurn")}</Link>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {replacing && (
        <EntryForm
          node={entry.node.id}
          replaces={entry}
          onClose={() => setReplacing(false)}
          onWritten={(written) => {
            setReplacing(false);
            navigate(`/memory/${written}`);
          }}
        />
      )}
    </div>
  );
}

/** A text made on request, to read and to copy. */
function MadeText({ title, load, onClose }: { title: string; load: () => Promise<{ markdown: string }>; onClose: () => void }) {
  const made = useLoad(load, []);
  return (
    <Dialog title={title} onClose={onClose} wide>
      {!made.data ? (
        <Loading of={made} />
      ) : (
        <>
          <Copyable text={made.data.markdown} />
          <pre className="prose" data-testid="document">
            {made.data.markdown}
          </pre>
        </>
      )}
    </Dialog>
  );
}

interface Manual {
  page: { version: string; title: string; body: string; published_at: string; published_by: string; maybe_stale_since: string | null } | null;
  versions: { id: string; title: string; status: string; ai: boolean; by: string; created_at: string; decided_by: string | null; note: string; characters: number }[];
  can: { write: boolean; publish: boolean };
}

function ManualEditor({ node, from, onClose, onSaved }: { node: string; from: { title: string; body: string } | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const [title, setTitle] = useState(from?.title ?? "");
  const [body, setBody] = useState(from?.body ?? t("manual.template"));
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("manual.write")} onClose={onClose} wide>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => post(`/api/v1/nodes/${node}/manual`, { title, body }))) onSaved();
        }}
      >
        <Field label={t("manual.titleLabel")}>
          <TextInput value={title} onChange={setTitle} required autoFocus />
        </Field>
        <Field label={t("manual.body")} hint={t("manual.bodyHint")}>
          <textarea rows={18} value={body} onChange={(event) => setBody(event.target.value)} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("manual.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function ManualCard({ node }: { node: { id: string; name?: string } }) {
  const { t } = useI18n();
  const manual = useLoad(() => get<Manual>(`/api/v1/nodes/${node.id}/manual`), [node.id]);
  const [editing, setEditing] = useState(false);
  const [reading, setReading] = useState<string | null>(null);
  const version = useLoad(() => (reading ? get<{ title: string; body: string }>(`/api/v1/manual-versions/${reading}`) : Promise.resolve(null)), [reading]);
  if (manual.error) return null;
  if (!manual.data) return <Loading of={manual} />;
  const { page, versions, can } = manual.data;
  const drafts = versions.filter((candidate) => candidate.status === "draft");
  return (
    <section className="card" data-testid="manual">
      <div className="actions spread">
        <h2>{page ? page.title : t("manual.title")}</h2>
        {can.write && <Button onClick={() => setEditing(true)}>{page ? t("manual.edit") : t("manual.write")}</Button>}
      </div>
      {page ? (
        <>
          {page.maybe_stale_since && (
            <p className="warning" data-testid="manual-stale">
              {t("manual.maybeStale")} <Time at={page.maybe_stale_since} />
            </p>
          )}
          <pre className="prose">{page.body}</pre>
          <p className="hint">
            {t("manual.publishedBy", { name: page.published_by })} <Time at={page.published_at} />
          </p>
        </>
      ) : (
        <p className="muted">{t("manual.none")}</p>
      )}
      {drafts.length > 0 && (
        <>
          <h3>{t("manual.drafts")}</h3>
          <ul className="plain">
            {drafts.map((draft) => (
              <li key={draft.id}>
                {draft.title}{" "}
                <span className="hint">
                  {draft.by}
                  {draft.ai && ` · ${t("memory.byAi")}`} · <Time at={draft.created_at} />
                </span>{" "}
                <Button onClick={() => setReading(draft.id)}>{t("manual.read")}</Button>
                {can.publish && (
                  <>
                    {" "}
                    <ConfirmButton title={t("manual.publish")} message={t("manual.publishConfirm")} confirmLabel={t("manual.publish")} kind="primary" action={() => post(`/api/v1/manual-versions/${draft.id}/publish`, {}).then(manual.reload)}>
                      {t("manual.publish")}
                    </ConfirmButton>{" "}
                    <ConfirmButton title={t("manual.reject")} message={t("manual.rejectConfirm")} confirmLabel={t("manual.reject")} action={() => post(`/api/v1/manual-versions/${draft.id}/reject`, {}).then(manual.reload)}>
                      {t("manual.reject")}
                    </ConfirmButton>
                  </>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {editing && (
        <ManualEditor
          node={node.id}
          from={page}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            manual.reload();
          }}
        />
      )}
      {reading && (
        <Dialog title={version.data?.title ?? t("manual.read")} onClose={() => setReading(null)} wide>
          {version.data ? <pre className="prose">{version.data.body}</pre> : <Loading of={version} />}
        </Dialog>
      )}
    </section>
  );
}

/** A node's tab: its page for people, and what its sessions are told. */
export function MemoryTab({ node }: { node: { id: string; name?: string } }) {
  const { t } = useI18n();
  const [writing, setWriting] = useState(false);
  const [made, setMade] = useState<"export" | "report" | null>(null);
  const [round, setRound] = useState(0);
  return (
    <>
      <ManualCard node={node} />
      <section className="card">
        <div className="actions spread">
          <h2>{t("memory.onNode")}</h2>
          <div className="actions wrap">
            <Button onClick={() => setMade("report")}>{t("report.week")}</Button>
            <Button onClick={() => setMade("export")}>{t("memory.export")}</Button>
            <Button kind="primary" onClick={() => setWriting(true)}>
              {t("memory.new")}
            </Button>
          </div>
        </div>
        <p className="hint">{t("memory.onNodeHint")}</p>
        <Entries key={round} node={node.id} above />
      </section>
      {writing && (
        <EntryForm
          node={node.id}
          onClose={() => setWriting(false)}
          onWritten={(id, status) => {
            setWriting(false);
            if (status === "proposed") navigate(`/memory/${id}`);
            else setRound(round + 1);
          }}
        />
      )}
      {made === "export" && <MadeText title={t("memory.export")} load={() => get(`/api/v1/nodes/${node.id}/memory/export`)} onClose={() => setMade(null)} />}
      {made === "report" && <MadeText title={t("report.week")} load={() => get(`/api/v1/nodes/${node.id}/report`)} onClose={() => setMade(null)} />}
    </>
  );
}

/** Release notes for what went out between two versions. */
export function ReleaseNotes({ node, from, to }: { node: string; from: string; to: string }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t("report.notes")}</Button>
      {open && (
        <MadeText
          title={t("report.notes")}
          load={() => get(`/api/v1/nodes/${node}/deploy/notes?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}

// ── work handed over ────────────────────────────────────────────────────

export interface Handover {
  id: string;
  session: { id: string; name: string };
  node: { id: string; name: string };
  from: { id: string; name: string };
  to: { id: string; name: string | null } | null;
  branch: string;
  base: string;
  commit: string;
  state: string;
  error: string;
  taken_by: string | null;
  taken_session: string | null;
  created_at: string;
  updated_at: string;
  mine: boolean;
  can: { take: boolean; withdraw: boolean };
  note?: string;
  summary?: string;
}

/** In a session's page: hand its work to someone, and how that stands. */
export function HandOver({ session, state, onChanged }: { session: { id: string; name: string }; state: { id: string; state: string; to: string | null; taken_by: string | null; error: string } | null; onChanged: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const subjects = useLoad(() => (open ? get<Subjects>("/api/v1/subjects") : Promise.resolve(null)), [open]);
  const [to, setTo] = useState("");
  const [note, setNote] = useState("");
  const { run, busy, error } = useAction();
  const people = (subjects.data?.accounts ?? []).filter((account) => account.status === "active");
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t("handover.give")}</Button>
      {state && state.state !== "withdrawn" && (
        <Link to={`/handover/${state.id}`} className="hint">
          {label(t, "handover.state", state.state)}
        </Link>
      )}
      {open && (
        <Dialog title={t("handover.giveTitle", { name: session.name })} onClose={() => setOpen(false)}>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              let given: { id: string } | undefined;
              if ((await run(async () => (given = await post(`/api/v1/sessions/${session.id}/handover`, { to: to || null, note })))) && given) {
                setOpen(false);
                onChanged();
                navigate(`/handover/${given.id}`);
              }
            }}
          >
            <p>{t("handover.giveHint")}</p>
            <Field label={t("handover.to")}>
              <Select value={to} onChange={setTo} options={[{ value: "", label: t("handover.anyone") }, ...people.map((person) => ({ value: person.id, label: person.display_name }))]} />
            </Field>
            <Field label={t("handover.note")} hint={t("handover.noteHint")}>
              <textarea rows={5} value={note} onChange={(event) => setNote(event.target.value)} />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
              <Button type="submit" kind="primary" disabled={busy}>
                {t("handover.give")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}

export function HandoverPage({ id, take }: { id: string; take: (handover: Handover, onClose: () => void) => ReactNode }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<Handover>(`/api/v1/handovers/${id}`), [id], 4000);
  const [taking, setTaking] = useState(false);
  if (!loaded.data) {
    return (
      <>
        <Loading of={loaded} />
        <p>
          <Link to="/">{t("session.backHome")}</Link>
        </p>
      </>
    );
  }
  const handover = loaded.data;
  return (
    <div data-testid="handover">
      <div className="actions spread">
        <h1>
          {t("handover.title", { name: handover.session.name })} <span className={`badge handover-${handover.state}`}>{label(t, "handover.state", handover.state)}</span>
        </h1>
        <div className="actions wrap">
          {handover.can.take && (
            <Button kind="primary" onClick={() => setTaking(true)}>
              {t("handover.take")}
            </Button>
          )}
          {handover.can.withdraw && (
            <ConfirmButton title={t("handover.withdraw")} message={t("handover.withdrawConfirm")} confirmLabel={t("handover.withdraw")} action={() => post(`/api/v1/handovers/${id}/withdraw`, {}).then(loaded.reload)}>
              {t("handover.withdraw")}
            </ConfirmButton>
          )}
        </div>
      </div>
      <p className="hint">
        <Link to={`/node/${handover.node.id}/sessions`}>{handover.node.name}</Link> · {t("handover.from", { name: handover.from.name })} ·{" "}
        {handover.to ? t("handover.forOne", { name: handover.to.name ?? "—" }) : t("handover.forAnyone")} · <code>{handover.branch}</code> · <Time at={handover.created_at} />
      </p>
      {handover.state === "sending" && <p className="hint">{t("handover.sending")}</p>}
      {handover.state === "failed" && <p className="error">{handover.error}</p>}
      {handover.state === "taken" && (
        <p className="hint">
          {t("handover.takenBy", { name: handover.taken_by ?? "—" })} {handover.taken_session && <Link to={`/session/${handover.taken_session}`}>{t("handover.theirSession")}</Link>}
        </p>
      )}
      {handover.can.take && <p className="hint">{t("handover.takeHint")}</p>}
      {handover.summary && (
        <section className="card">
          <pre className="prose" data-testid="handover-summary">
            {handover.summary}
          </pre>
        </section>
      )}
      {taking && take(handover, () => setTaking(false))}
    </div>
  );
}

// ── on the home page ────────────────────────────────────────────────────

export interface HomeKnowledge {
  memory_for_me?: { id: string; kind: string; summary: string; by: string; ai: boolean; node_name: string }[];
  handovers_for_me?: { id: string; session_name: string; node_name: string; by: string; for_me: boolean; updated_at: string }[];
}

export function HomeKnowledgeCards({ home }: { home: HomeKnowledge }) {
  const { t } = useI18n();
  const proposals = home.memory_for_me ?? [];
  const handovers = home.handovers_for_me ?? [];
  return (
    <>
      {handovers.length > 0 && (
        <section className="card request" data-testid="handovers-for-me">
          <h2>{t("home.handovers")}</h2>
          <ul className="plain">
            {handovers.map((handover) => (
              <li key={handover.id}>
                <Link to={`/handover/${handover.id}`}>{handover.session_name}</Link>{" "}
                <span className="hint">
                  {handover.node_name} · {t("handover.from", { name: handover.by })} · {handover.for_me ? t("handover.forYou") : t("handover.forAnyone")} · <Time at={handover.updated_at} />
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {proposals.length > 0 && (
        <section className="card request" data-testid="memory-for-me">
          <h2>{t("home.memory")}</h2>
          <ul className="plain">
            {proposals.map((entry) => (
              <li key={entry.id}>
                <span className="badge">{label(t, "memory.kind", entry.kind)}</span> <Link to={`/memory/${entry.id}`}>{entry.summary}</Link>{" "}
                <span className="hint">
                  {entry.node_name} · {entry.by}
                  {entry.ai && ` · ${t("memory.byAi")}`}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

/** In a turn's record: what it wrote to the memory, and what it read. */
export function TurnMemory({ entries }: { entries: { id: string; kind: string; summary: string; status: string; written: boolean }[] }) {
  const { t } = useI18n();
  if (entries.length === 0) return null;
  return (
    <>
      {entries.map((entry) => (
        <li key={entry.id}>
          {entry.written ? t("turn.memoryWritten") : t("turn.memoryRead")} <Link to={`/memory/${entry.id}`}>{entry.summary}</Link>{" "}
          {entry.status !== "active" && <span className="badge">{label(t, "memory.status", entry.status)}</span>}
        </li>
      ))}
    </>
  );
}
