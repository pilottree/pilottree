// A review, and back: what was remarked on a delivery, and — for the
// person whose session it is — having their own AI told what the review
// asked for. What a reviewer wrote reaches someone else's AI no other way.
import { useState } from "react";

import { del, get, post } from "../api";
import { useI18n } from "../i18n";
import { Button, ErrorText, Field, Link, TextInput, Time, useAction } from "../ui";

export interface Comment {
  id: string;
  by: string;
  path: string;
  line: number | null;
  body: string;
  created_at: string;
  can_remove: boolean;
}

export interface Reviewed {
  id: string;
  state: string;
  conflicts: string[];
  file_list: { path: string }[];
  comments?: Comment[];
  follows?: { id: string; title: string; decided_by: string | null; note: string; comments: Comment[] };
  can: { comment?: boolean; hand_back?: boolean; update_branch?: boolean };
}

function Remarks({ comments, onChanged }: { comments: Comment[]; onChanged?: () => void }) {
  const { t } = useI18n();
  return (
    <ul className="plain remarks" data-testid="remarks">
      {comments.map((comment) => (
        <li key={comment.id}>
          <p>
            <strong>{comment.by}</strong>{" "}
            <span className="hint">
              {comment.path ? <code>{comment.line ? `${comment.path}:${comment.line}` : comment.path}</code> : t("review.onWhole")} · <Time at={comment.created_at} />
            </span>{" "}
            {comment.can_remove && onChanged && (
              <button type="button" className="linklike" onClick={() => del(`/api/v1/delivery-comments/${comment.id}`).then(onChanged)}>
                {t("review.takeBack")}
              </button>
            )}
          </p>
          <p className="remark">{comment.body}</p>
        </li>
      ))}
    </ul>
  );
}

/** Having one's own AI told: the words are shown first, then sent by one's own word. */
function Hand({ delivery, kind, onDone }: { delivery: Reviewed; kind: "changes" | "update"; onDone: () => void }) {
  const { t } = useI18n();
  const [text, setText] = useState<string | null>(null);
  const [sent, setSent] = useState(false);
  const { run, busy, error } = useAction();
  return (
    <div className="hand" data-testid={`hand-${kind}`}>
      {text === null ? (
        <Button disabled={busy} onClick={() => run(async () => setText((await get<{ text: string }>(`/api/v1/deliveries/${delivery.id}/instruction?kind=${kind}`)).text))}>
          {kind === "changes" ? t("review.showChanges") : t("review.showUpdate")}
        </Button>
      ) : (
        <>
          <p className="hint">{t("review.wouldSay")}</p>
          <blockquote className="instruction">{text}</blockquote>
          {sent ? (
            <p className="ok">{t("review.told")}</p>
          ) : (
            <div className="actions">
              <Button onClick={() => setText(null)}>{t("common.cancel")}</Button>
              <Button
                kind="primary"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await post(`/api/v1/deliveries/${delivery.id}/hand`, { kind });
                    setSent(true);
                    onDone();
                  })
                }
              >
                {t("review.tell")}
              </Button>
            </div>
          )}
        </>
      )}
      <ErrorText error={error} />
    </div>
  );
}

export function Review({ delivery, onChanged }: { delivery: Reviewed; onChanged: () => void }) {
  const { t } = useI18n();
  const [path, setPath] = useState("");
  const [line, setLine] = useState("");
  const [body, setBody] = useState("");
  const { run, busy, error } = useAction();
  const comments = delivery.comments ?? [];
  const nothing = comments.length === 0 && !delivery.follows && !delivery.can.comment && !delivery.can.hand_back && !(delivery.can.update_branch && delivery.conflicts.length > 0);
  if (nothing) return null;
  return (
    <section className="card" data-testid="review">
      <h2>{t("review.title")}</h2>
      {delivery.follows && (
        <details open={comments.length === 0}>
          <summary>
            {t("review.follows")} <Link to={`/delivery/${delivery.follows.id}`}>{delivery.follows.title}</Link>
            {delivery.follows.decided_by ? ` — ${t("review.sentBackBy", { name: delivery.follows.decided_by })}` : ""}
            {delivery.follows.note ? `: ${delivery.follows.note}` : ""}
          </summary>
          <Remarks comments={delivery.follows.comments} />
        </details>
      )}
      {comments.length === 0 ? delivery.can.comment && <p className="muted">{t("review.none")}</p> : <Remarks comments={comments} onChanged={onChanged} />}
      {delivery.can.comment && (
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            if (await run(() => post(`/api/v1/deliveries/${delivery.id}/comments`, { path, line: path && line ? Number(line) : null, body }))) {
              setBody("");
              setLine("");
              onChanged();
            }
          }}
        >
          <div className="grid">
            <Field label={t("review.about")}>
              <select value={path} onChange={(event) => setPath(event.target.value)}>
                <option value="">{t("review.whole")}</option>
                {delivery.file_list.map((file) => (
                  <option key={file.path} value={file.path}>
                    {file.path}
                  </option>
                ))}
              </select>
            </Field>
            {path && (
              <Field label={t("review.line")}>
                <TextInput value={line} onChange={setLine} inputMode="numeric" />
              </Field>
            )}
          </div>
          <Field label={t("review.remark")}>
            <textarea value={body} onChange={(event) => setBody(event.target.value)} rows={3} required data-testid="remark-body" />
          </Field>
          <ErrorText error={error} />
          <div className="actions">
            <Button type="submit" disabled={busy}>
              {t("review.add")}
            </Button>
          </div>
        </form>
      )}
      {delivery.can.hand_back && (
        <>
          <p>{t("review.sentBack")}</p>
          <Hand delivery={delivery} kind="changes" onDone={onChanged} />
        </>
      )}
      {delivery.can.update_branch && (delivery.conflicts.length > 0 || delivery.state !== "rejected") && (
        <>
          <p className="hint">{delivery.conflicts.length > 0 ? t("review.doesNotMerge") : t("review.mayHaveMoved")}</p>
          <Hand delivery={delivery} kind="update" onDone={onChanged} />
        </>
      )}
    </section>
  );
}
