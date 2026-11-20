// A person's own browser: a browser on a machine of the project's, shown
// here, in which they sign in to what the project uses. Nobody else is
// shown it. And where the nodes one sees are entered.
import { useEffect, useRef, useState } from "react";

import { type TreeNode, del, get, post, put } from "../api";
import type { Session } from "../app";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Dialog, ErrorText, Link, Loading, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";

interface Action {
  id: string;
  session: { id: string; name: string };
  kind: string;
  summary: string;
  url: string;
  state: string;
  error: string;
  asked_at: string;
  done_at: string | null;
}

interface Mine {
  available: boolean;
  host: { name: string; online: boolean; max: number } | null;
  browser: {
    id: string;
    state: "running" | "starting" | "stopped" | "failed";
    detail: string;
    machine: { id: string; name: string };
    lets_ai: boolean;
    last_used_at: string | null;
    stopped_at: string | null;
    stop_reason: string;
  } | null;
  can: { use: boolean; let_ai: boolean };
  idle_minutes: number;
  visits_kept: boolean;
  asks: Action[];
  actions: Action[];
}

interface Other {
  id: string;
  of: string;
  state: string;
  machine: { id: string; name: string };
  last_used_at: string | null;
}

interface Visit {
  url: string;
  title: string;
  at: string;
}

/** How often the console says its owner is looking, while they are. */
const SEEN_EVERY = 30_000;
/** A panel nobody has had in front of them for this long lets go of the picture. */
const HIDDEN_FOR = 5 * 60_000;

export function BrowserPage({ session }: { session: Session }) {
  const { t } = useI18n();
  const mine = usePoll(() => get<Mine>("/api/v1/browser"), [], 5000);
  // The address the panel shows; it opens the browser once, so it is
  // asked for only when someone asks to look.
  const [shown, setShown] = useState<string | null>(null);
  const [address, setAddress] = useState("");
  const [visits, setVisits] = useState(false);
  const open = useAction();
  const act = useAction();
  const state = mine.data?.browser?.state;
  const running = state === "running";

  // Stopped — by its owner elsewhere, for being idle, by whoever manages
  // the machine: there is nothing to show any more. (Only once it has
  // been seen running: just opened, what is known of it is still from
  // before.)
  const seenRunning = useRef(false);
  useEffect(() => {
    if (state === "running") seenRunning.current = true;
    else if (seenRunning.current) {
      seenRunning.current = false;
      if (shown) setShown(null);
    }
  }, [shown, state]);

  // While it is in front of someone, the console says so; hidden for a
  // while, the panel lets go, and the browser may stop for being idle.
  const hiddenSince = useRef<number | null>(null);
  useEffect(() => {
    if (!shown) return;
    const tick = () => {
      if (document.visibilityState === "visible") {
        hiddenSince.current = null;
        post("/api/v1/browser/seen").catch(() => {});
      } else {
        hiddenSince.current ??= Date.now();
        if (Date.now() - hiddenSince.current > HIDDEN_FOR) setShown(null);
      }
    };
    tick();
    const timer = setInterval(tick, SEEN_EVERY);
    return () => clearInterval(timer);
  }, [shown]);

  if (!mine.data) {
    return (
      <>
        <h1>{t("browser.title")}</h1>
        <Loading of={mine} />
      </>
    );
  }
  const { browser, can, asks, actions } = mine.data;
  const look = () =>
    open.run(async () => {
      const { url } = await post<{ url: string }>("/api/v1/browser/open", { embed: true });
      setShown(url);
      mine.reload();
    });
  const ownTab = () =>
    open.run(async () => {
      const { url } = await post<{ url: string }>("/api/v1/browser/open", { embed: false });
      window.open(url, "_blank", "noopener");
    });
  const go = () =>
    act.run(async () => {
      const typed = address.trim();
      await post("/api/v1/browser/visit", { url: /^[a-z]+:\/\//i.test(typed) ? typed : `https://${typed}` });
      setAddress("");
    });
  const answer = (ask: Action, allow: boolean) =>
    act.run(async () => {
      await post(`/api/v1/browser/asks/${ask.id}`, { allow });
      mine.reload();
    });

  return (
    <>
      <h1>{t("browser.title")}</h1>
      <p className="hint">{t("browser.intro")}</p>
      {!mine.data.available ? (
        <section className="card">
          <p>{t("browser.unavailable")}</p>
          {session.account.platform_admin && (
            <p className="hint">
              {t("browser.unavailableAdmin")} <Link to="/admin/settings">{t("admin.tab.settings")}</Link>
            </p>
          )}
        </section>
      ) : !can.use && !browser ? (
        <section className="card">
          <p>{t("browser.notAllowed")}</p>
        </section>
      ) : (
        <section className="card" data-testid="browser">
          <div className="actions spread wrap">
            <p>
              <span className={`badge run-${state === "running" ? "running" : state === "failed" ? "failed" : "stopped"}`} data-testid="browser-state">
                {label(t, "browser.state", state ?? "none")}
              </span>{" "}
              {browser ? t("browser.on", { machine: browser.machine.name }) : t("browser.onHost", { machine: mine.data.host?.name ?? "" })}
              {browser?.state === "stopped" && browser.stop_reason && <span className="hint"> · {label(t, "browser.stopped", browser.stop_reason)}</span>}
            </p>
            <div className="actions wrap">
              {shown ? (
                <>
                  <Button onClick={ownTab} disabled={open.busy}>
                    {t("browser.ownTab")}
                  </Button>
                  <Button onClick={() => setShown(null)}>{t("browser.hide")}</Button>
                </>
              ) : (
                can.use && (
                  <Button kind="primary" onClick={look} disabled={open.busy}>
                    {open.busy ? t("browser.starting") : browser ? t("browser.open") : t("browser.make")}
                  </Button>
                )
              )}
              {browser && browser.state !== "stopped" && (
                <Button
                  disabled={act.busy}
                  onClick={() =>
                    act.run(async () => {
                      await post("/api/v1/browser/stop");
                      setShown(null);
                      mine.reload();
                    })
                  }
                >
                  {t("browser.stop")}
                </Button>
              )}
            </div>
          </div>
          {browser?.state === "failed" && <p className="warning">{browser.detail}</p>}
          <ErrorText error={open.error ?? act.error} />
          {mine.data.host && !mine.data.host.online && <p className="warning">{t("browser.hostAway", { machine: mine.data.host.name })}</p>}

          {asks.map((ask) => (
            <div key={ask.id} className="warning" data-testid="browser-ask">
              <p>
                {t("browser.asks", { session: ask.session.name })} <strong>{ask.summary}</strong>
              </p>
              <div className="actions">
                <Button kind="primary" disabled={act.busy} onClick={() => answer(ask, true)}>
                  {t("browser.allow")}
                </Button>
                <Button disabled={act.busy} onClick={() => answer(ask, false)}>
                  {t("browser.refuse")}
                </Button>
              </div>
            </div>
          ))}

          {shown && (
            <>
              <form
                className="row browser-go"
                onSubmit={(event) => {
                  event.preventDefault();
                  void go();
                }}
              >
                <TextInput value={address} onChange={setAddress} placeholder={t("browser.address")} required />
                <Button type="submit" disabled={act.busy}>
                  {t("browser.go")}
                </Button>
              </form>
              <iframe className="browser-screen" src={shown} title={t("browser.title")} allow="fullscreen; autoplay; clipboard-read; clipboard-write" data-testid="browser-screen" />
            </>
          )}
          {!shown && <p className="hint">{t("browser.idle", { minutes: mine.data.idle_minutes })}</p>}

          <ul className="plain browser-notes">
            <li>{mine.data.visits_kept ? t("browser.visitsKept") : t("browser.visitsNotKept")}{" "}
              {browser && mine.data.visits_kept && (
                <button type="button" className="linklike" onClick={() => setVisits(true)}>
                  {t("browser.seeVisits")}
                </button>
              )}
            </li>
            <li>{t("browser.limits")}</li>
          </ul>

          {browser && (can.let_ai || browser.lets_ai) && (
            <div className="browser-ai">
              <label>
                <input
                  type="checkbox"
                  checked={browser.lets_ai}
                  disabled={act.busy || (!running && !browser.lets_ai)}
                  onChange={(event) => {
                    const on = event.target.checked;
                    void act.run(async () => {
                      await put("/api/v1/browser/ai", { on });
                      mine.reload();
                    });
                  }}
                />{" "}
                {t("browser.letAi")}
              </label>
              <p className="hint">{t("browser.letAiHint")}</p>
            </div>
          )}
          {actions.length > 0 && (
            <>
              <h3>{t("browser.aiDid")}</h3>
              <table>
                <tbody>
                  {actions.map((action) => (
                    <tr key={action.id}>
                      <td>
                        <Time at={action.done_at ?? action.asked_at} zone={session.account.timezone} />
                      </td>
                      <td>
                        <Link to={`/session/${action.session.id}`}>{action.session.name}</Link>
                      </td>
                      <td>
                        {action.summary}
                        {action.error && <div className="hint">{action.error}</div>}
                      </td>
                      <td>{label(t, "browser.action", action.state)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
          {browser && (
            <div className="actions">
              <ConfirmButton
                kind="danger"
                title={t("browser.removeTitle")}
                message={t("browser.removeMessage")}
                confirmLabel={t("browser.remove")}
                action={async () => {
                  await del("/api/v1/browser");
                  setShown(null);
                  mine.reload();
                }}
              >
                {t("browser.remove")}
              </ConfirmButton>
            </div>
          )}
        </section>
      )}
      <p>
        <Link to="/entrances">{t("browser.entrances")}</Link>
      </p>
      <Others session={session} />
      {visits && <Visits path="/api/v1/browser/visits" zone={session.account.timezone} onClose={() => setVisits(false)} />}
    </>
  );
}

function Visits({ path, zone, onClose }: { path: string; zone: string; onClose: () => void }) {
  const { t } = useI18n();
  const visits = useLoad(() => get<{ visits: Visit[]; of?: string }>(path), [path]);
  return (
    <Dialog title={visits.data?.of ? t("browser.visitsOf", { name: visits.data.of }) : t("browser.visitsTitle")} onClose={onClose} wide>
      <p className="hint">{t("browser.visitsHint")}</p>
      <Loading of={visits} />
      {visits.data &&
        (visits.data.visits.length === 0 ? (
          <p className="muted">{t("browser.noVisits")}</p>
        ) : (
          <table data-testid="browser-visits">
            <tbody>
              {visits.data.visits.map((visit, index) => (
                <tr key={index}>
                  <td>
                    <Time at={visit.at} zone={zone} />
                  </td>
                  <td>
                    <code>{visit.url}</code>
                    {visit.title && <div className="hint">{visit.title}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      <div className="actions">
        <Button onClick={onClose}>{t("common.close")}</Button>
      </div>
    </Dialog>
  );
}

/** Other people's browsers on machines one manages: that they are there, never what is in them. */
function Others({ session }: { session: Session }) {
  const { t } = useI18n();
  const others = usePoll(() => get<{ browsers: Other[]; visits_readable: boolean }>("/api/v1/browsers"), [], 15000);
  const [reading, setReading] = useState<Other | null>(null);
  const act = useAction();
  if (!others.data || others.data.browsers.length === 0) return null;
  return (
    <section className="card" data-testid="browsers-others">
      <h2>{t("browser.others")}</h2>
      <p className="hint">{t("browser.othersHint")}</p>
      <ErrorText error={act.error} />
      <table>
        <thead>
          <tr>
            <th>{t("browser.whose")}</th>
            <th>{t("browser.machine")}</th>
            <th>{t("browser.stateColumn")}</th>
            <th>{t("browser.lastUsed")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {others.data.browsers.map((other) => (
            <tr key={other.id}>
              <td>{other.of}</td>
              <td>
                <Link to={`/node/${other.machine.id}`}>{other.machine.name}</Link>
              </td>
              <td>{label(t, "browser.state", other.state)}</td>
              <td>
                <Time at={other.last_used_at} zone={session.account.timezone} />
              </td>
              <td className="actions wrap">
                {other.state !== "stopped" && (
                  <Button
                    disabled={act.busy}
                    onClick={() =>
                      act.run(async () => {
                        await post(`/api/v1/browsers/${other.id}/stop`);
                        others.reload();
                      })
                    }
                  >
                    {t("browser.stop")}
                  </Button>
                )}
                {others.data!.visits_readable && <Button onClick={() => setReading(other)}>{t("browser.seeVisits")}</Button>}
                <ConfirmButton
                  kind="danger"
                  title={t("browser.removeOtherTitle", { name: other.of })}
                  message={t("browser.removeOtherMessage", { name: other.of })}
                  confirmLabel={t("browser.remove")}
                  action={async () => {
                    await del(`/api/v1/browsers/${other.id}`);
                    others.reload();
                  }}
                >
                  {t("browser.remove")}
                </ConfirmButton>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {reading && <Visits path={`/api/v1/admin/browsers/${reading.id}/visits`} zone={session.account.timezone} onClose={() => setReading(null)} />}
    </section>
  );
}

// ── where nodes are entered ─────────────────────────────────────────────

/** Where a node is entered, if it says: an address of its own, or — for a site — its name. */
export function entranceOf(node: Pick<TreeNode, "type" | "name" | "attrs">): string | null {
  const own = typeof node.attrs?.url === "string" ? node.attrs.url.trim() : "";
  const url = own || (node.type === "site" && node.name && !/[\s/]/.test(node.name) ? `https://${node.name}` : "");
  return /^https?:\/\/[^\s/]+/i.test(url) ? url : null;
}

/** The two ways into a node that says where it is entered: directly, and in one's own browser here. */
export function Entrance({ node }: { node: Pick<TreeNode, "id" | "type" | "name" | "attrs"> }) {
  const { t } = useI18n();
  const act = useAction();
  const url = entranceOf(node);
  if (!url) return null;
  return (
    <span className="entrance" data-testid="entrance">
      <a href={url} target="_blank" rel="noopener noreferrer">
        {t("entrance.open")}
      </a>
      {" · "}
      <button
        type="button"
        className="linklike"
        disabled={act.busy}
        onClick={() =>
          act.run(async () => {
            await post("/api/v1/browser/visit", { node: node.id });
            navigate("/browser");
          })
        }
      >
        {act.busy ? t("browser.starting") : t("entrance.openInBrowser")}
      </button>
      <ErrorText error={act.error} />
    </span>
  );
}

interface EntranceRow {
  node: string;
  name: string;
  type: string;
  path: string;
  url: string;
}

/** Where the nodes one sees are entered. One's own browser opens on this page. */
export function EntrancesPage() {
  const { t } = useI18n();
  const entrances = useLoad(() => get<{ entrances: EntranceRow[] }>("/api/v1/entrances"), []);
  return (
    <>
      <h1>{t("entrance.title")}</h1>
      <p className="hint">{t("entrance.intro")}</p>
      <Loading of={entrances} />
      {entrances.data &&
        (entrances.data.entrances.length === 0 ? (
          <p className="muted">{t("entrance.none")}</p>
        ) : (
          <section className="card">
            <table data-testid="entrances">
              <tbody>
                {entrances.data.entrances.map((entrance) => (
                  <tr key={entrance.node}>
                    <td>
                      <a href={entrance.url} rel="noopener noreferrer">
                        <strong>{entrance.name}</strong>
                      </a>
                      <div className="hint">
                        {label(t, "nodeType", entrance.type)} · <Link to={`/node/${entrance.node}`}>{entrance.path}</Link>
                      </div>
                    </td>
                    <td>
                      <code>{entrance.url}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        ))}
    </>
  );
}
