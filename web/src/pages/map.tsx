// The service map, what was found and waits to go on it, incidents and
// alerts, content packs, and the tree as a file.

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { type Registry, type Subjects, type Tree, type TreeNode, del, get, patch, post, put } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Select, Tabs, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";
import type { Agent } from "./agent";
import { Entrance } from "./browser";

interface Found {
  kind: string;
  key: string;
  facts: Record<string, unknown>;
  drift: "missing" | "stopped" | null;
  since: string | null;
  last_seen: string;
}

interface MapState {
  found: Record<string, Found[]>;
  pending: Record<string, number>;
  unexplained: Record<string, { count: number; last: string | null }>;
}

/** Tree, map, and what was found: three looks at the same thing. */
export function TreeViews({ current, pending }: { current: "tree" | "map" | "found"; pending?: number }) {
  const { t } = useI18n();
  const polled = usePendingCount();
  const waits = pending ?? polled;
  return (
    <Tabs
      current={current}
      tabs={[
        { id: "tree", label: t("map.viewTree"), to: "/tree" },
        { id: "map", label: t("map.viewMap"), to: "/map" },
        { id: "found", label: waits > 0 ? t("map.viewFoundCount", { count: waits }) : t("map.viewFound"), to: "/found" },
      ]}
    />
  );
}

function usePendingCount(): number {
  const state = usePoll(() => get<MapState>("/api/v1/map/state"), [], 30000);
  return Object.values(state.data?.pending ?? {}).reduce((sum, count) => sum + count, 0);
}

const texts = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []);
const text = (value: unknown): string => (typeof value === "string" ? value : "");

/** What was seen of something found, in a line. */
function factsLine(kind: string, facts: Record<string, unknown>): string {
  if (kind === "site") return [texts(facts.domains).join(", "), texts(facts.to).length > 0 ? `→ ${texts(facts.to).join(", ")}` : ""].filter(Boolean).join(" ");
  if (kind === "container") return [text(facts.image), text(facts.status) || text(facts.state), texts(facts.ports).join(" ")].filter(Boolean).join(" · ");
  return [text(facts.description), [text(facts.state), text(facts.status)].filter(Boolean).join("/")].filter(Boolean).join(" · ");
}

// ── the map ─────────────────────────────────────────────────────────────

interface Line {
  id: string;
  d: string;
  color: string;
  dashed: boolean;
}

export function MapPage() {
  const { t } = useI18n();
  const tree = usePoll(() => get<Tree>("/api/v1/tree"), [], 20000);
  const registry = useLoad(() => get<Registry>("/api/v1/registry"), []);
  const agentList = usePoll(() => get<{ agents: Agent[] }>("/api/v1/agents"), [], 10000);
  const state = usePoll(() => get<MapState>("/api/v1/map/state"), [], 10000);
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [lines, setLines] = useState<Line[]>([]);
  const canvas = useRef<HTMLDivElement>(null);
  const places = useRef(new Map<string, HTMLElement>());

  const nodes = useMemo(() => (tree.data?.nodes ?? []).filter((node) => !node.placeholder), [tree.data]);
  const byId = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const machineTypes = useMemo(() => new Set((registry.data?.node_types ?? []).filter((kind) => kind.hosts_agent).map((kind) => kind.key)), [registry.data]);
  const colors = useMemo(() => new Map((registry.data?.edge_types ?? []).map((kind) => [kind.key, kind.color ?? "#64748b"])), [registry.data]);
  const agents = useMemo(() => new Map((agentList.data?.agents ?? []).map((agent) => [agent.node_id, agent])), [agentList.data]);

  // Each node goes in the box of the machine it is on; what is on no
  // machine, in the box of the folder it is filed under.
  const groups = useMemo(() => {
    const root = tree.data?.root ?? "";
    const isMachine = (node: TreeNode) => machineTypes.has(node.type ?? "");
    const home = (node: TreeNode): string => {
      let top = node.id;
      let at: TreeNode | undefined = node;
      while (at) {
        if (isMachine(at)) return at.id;
        if (at.parent_id === root || at.parent_id === null) top = at.id;
        at = at.parent_id ? byId.get(at.parent_id) : undefined;
      }
      return top;
    };
    const boxes = new Map<string, TreeNode[]>();
    for (const node of nodes) {
      if (node.id === root) continue;
      const box = home(node);
      if (!boxes.has(box)) boxes.set(box, []);
      // The box's own node is its heading; a folder is only a place.
      if (box !== node.id && node.type !== "folder") boxes.get(box)!.push(node);
    }
    return [...boxes.entries()]
      .map(([id, members]) => ({ head: byId.get(id)!, members }))
      .filter((box) => box.head && (isMachine(box.head) || box.members.length > 0 || box.head.type !== "folder"))
      .sort((a, b) => Number(isMachine(b.head)) - Number(isMachine(a.head)) || (a.head.name ?? "").localeCompare(b.head.name ?? ""));
  }, [nodes, byId, machineTypes, tree.data]);

  const edges = tree.data?.edges ?? [];
  const shownTypes = [...new Set(edges.map((edge) => edge.type))].sort();

  // Where each connection runs, from where its ends are drawn.
  const measure = () => {
    const frame = canvas.current?.getBoundingClientRect();
    if (!frame) return;
    const next: Line[] = [];
    for (const edge of edges) {
      if (hidden.has(edge.type)) continue;
      const from = places.current.get(edge.from_node)?.getBoundingClientRect();
      const to = places.current.get(edge.to_node)?.getBoundingClientRect();
      if (!from || !to) continue;
      // From the side that faces the other end.
      const y1 = from.top + from.height / 2 - frame.top;
      const y2 = to.top + to.height / 2 - frame.top;
      // One above the other, as in one box: around their right-hand side.
      const stacked = from.left < to.right && to.left < from.right;
      const leftToRight = from.left + from.width / 2 <= to.left + to.width / 2;
      const x1 = (stacked || leftToRight ? from.right : from.left) - frame.left;
      const x2 = (stacked || !leftToRight ? to.right : to.left) - frame.left;
      const bend = Math.max(24, Math.abs(x2 - x1) / 2);
      // Clear of whatever lies between them.
      const around = Math.max(x1, x2) + 36;
      const c1 = stacked ? around : leftToRight ? x1 + bend : x1 - bend;
      const c2 = stacked ? around : leftToRight ? x2 - bend : x2 + bend;
      next.push({ id: edge.id, d: `M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}`, color: colors.get(edge.type) ?? "#64748b", dashed: edge.status === "planned" });
    }
    setLines(next);
  };
  useLayoutEffect(measure, [tree.data, registry.data, state.data, hidden, selected]);
  useEffect(() => {
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  });

  if (!tree.data || !registry.data) return <Loading of={tree.error ? tree : registry} />;
  const place = (id: string) => (element: HTMLElement | null) => {
    if (element) places.current.set(id, element);
    else places.current.delete(id);
  };
  const pendingTotal = Object.values(state.data?.pending ?? {}).reduce((sum, count) => sum + count, 0);
  const chosen = selected ? byId.get(selected) : undefined;

  const chip = (node: TreeNode, depth: number, members: TreeNode[]) => {
    const found = state.data?.found[node.id] ?? [];
    const drift = found.find((item) => item.drift)?.drift ?? null;
    const changed = state.data?.unexplained[node.id];
    return (
      <li key={node.id} style={{ marginLeft: `${depth * 0.9}rem` }}>
        <button
          type="button"
          ref={place(node.id)}
          className={`map-node${node.status === "planned" ? " planned" : ""}${drift ? " drifted" : ""}${selected === node.id ? " selected" : ""}`}
          onClick={() => setSelected(node.id)}
          data-testid="map-node"
        >
          <span className="node-type">{label(t, "nodeType", node.type ?? "")}</span> {node.name}
          {drift && <span className="badge drift">{label(t, "map.drift", drift)}</span>}
          {changed && <span className="badge warn">{t("map.changed")}</span>}
        </button>
        {members.some((member) => member.parent_id === node.id) && <ul className="map-list">{members.filter((member) => member.parent_id === node.id).map((child) => chip(child, depth + 1, members))}</ul>}
      </li>
    );
  };

  return (
    <>
      <TreeViews current="map" pending={pendingTotal} />
      <div className="actions wrap map-legend">
        {shownTypes.map((kind) => (
          <label key={kind}>
            <input
              type="checkbox"
              checked={!hidden.has(kind)}
              onChange={() => {
                const next = new Set(hidden);
                if (next.has(kind)) next.delete(kind);
                else next.add(kind);
                setHidden(next);
              }}
            />{" "}
            <span className="swatch" style={{ background: colors.get(kind) ?? "#64748b" }} /> {label(t, "edgeType", kind)}
          </label>
        ))}
        <span className="hint">{t("map.legend")}</span>
      </div>
      <div className={chosen ? "map-split with-panel" : "map-split"}>
        <div className="map" ref={canvas} data-testid="map">
          <svg className="map-edges" aria-hidden="true">
            {lines.map((line) => (
              <path key={line.id} d={line.d} stroke={line.color} strokeDasharray={line.dashed ? "6 5" : undefined} fill="none" strokeWidth="2" />
            ))}
          </svg>
          {groups.length === 0 && <p className="muted">{t("map.empty")}</p>}
          {groups.map(({ head, members }) => {
            const agent = agents.get(head.id);
            const waits = state.data?.pending[head.id] ?? 0;
            const top = members.filter((member) => !members.some((other) => other.id === member.parent_id));
            return (
              <section key={head.id} className={`map-group${machineTypes.has(head.type ?? "") ? " machine" : ""}`} data-testid="map-group">
                <button type="button" ref={place(head.id)} className={`map-head${selected === head.id ? " selected" : ""}`} onClick={() => setSelected(head.id)}>
                  {agent && <span className={`dot agent-${agent.status}`} />} <span className="node-type">{label(t, "nodeType", head.type ?? "")}</span> {head.name}
                  {head.environment === "production" && <span className="badge production">{t("tree.production")}</span>}
                </button>
                {waits > 0 && (
                  <Link to={`/found/${head.id}`} className="badge warn">
                    {t("map.notOnMap", { count: waits })}
                  </Link>
                )}
                {members.length === 0 ? <p className="muted">{t("map.nothingHere")}</p> : <ul className="map-list">{top.map((node) => chip(node, 0, members))}</ul>}
              </section>
            );
          })}
        </div>
        {chosen && <NodeSide node={chosen} found={state.data?.found[chosen.id] ?? []} changed={state.data?.unexplained[chosen.id]} agent={agents.get(chosen.id)} parent={chosen.parent_id ? byId.get(chosen.parent_id) : undefined} onClose={() => setSelected(null)} />}
      </div>
    </>
  );
}

/** Beside the map: what a node is right now, and where to go from it. */
function NodeSide(props: { node: TreeNode; found: Found[]; changed?: { count: number; last: string | null }; agent?: Agent; parent?: TreeNode; onClose: () => void }) {
  const { t } = useI18n();
  const { node, found } = props;
  const sessions = useLoad(() => get<{ sessions: { id: string; name: string; state: string }[] }>(`/api/v1/sessions?node=${node.id}&archived=false`), [node.id]);
  const page = useLoad(() => get<{ page: { title: string } | null }>(`/api/v1/nodes/${node.id}/manual`).catch(() => ({ page: null })), [node.id]);
  const base = `/node/${node.id}`;
  return (
    <aside className="card map-side" data-testid="map-side">
      <div className="actions spread">
        <h2>{node.name}</h2>
        <Button onClick={props.onClose}>{t("common.close")}</Button>
      </div>
      <p className="hint">
        {label(t, "nodeType", node.type ?? "")}
        {props.parent && ` · ${props.parent.name}`}
        {node.status && node.status !== "live" && ` · ${label(t, "status", node.status)}`}
        {props.agent && ` · ${label(t, "agent.status", props.agent.status)}`}
      </p>
      {found.map((item) => (
        <div key={`${item.kind}/${item.key}`} className={item.drift ? "warning" : undefined} data-testid="map-found">
          <p>
            <strong>{label(t, "map.kind", item.kind)}</strong> <code>{item.key}</code>
          </p>
          {item.drift ? (
            <p>
              {label(t, "map.driftNote", item.drift)} <Time at={item.since} />
            </p>
          ) : (
            <p className="hint">{factsLine(item.kind, item.facts)}</p>
          )}
        </div>
      ))}
      {found.length === 0 && <p className="muted">{t("map.byHand")}</p>}
      <p>
        <Entrance node={node} />
      </p>
      {props.changed && (
        <p className="warning">
          {t("map.changedNote", { count: props.changed.count })} <Time at={props.changed.last} /> <Link to={`${base}/activity`}>{t("map.seeActivity")}</Link>
        </p>
      )}
      <ul className="plain">
        <li>
          <Link to={base}>{t("node.overview")}</Link> · <Link to={`${base}/activity`}>{t("node.activity")}</Link> · <Link to={`${base}/memory`}>{page.data?.page ? page.data.page.title : t("node.memory")}</Link>
        </li>
        <li>
          <Link to={`${base}/sessions`}>{t("map.terminal")}</Link> · <Link to={`${base}/operations`}>{t("map.logs")}</Link> · <Link to={`${base}/deploy`}>{t("node.deploy")}</Link>
        </li>
      </ul>
      {(sessions.data?.sessions ?? []).length > 0 && (
        <>
          <h3>{t("node.sessions")}</h3>
          <ul className="plain">
            {sessions.data!.sessions.slice(0, 6).map((session) => (
              <li key={session.id}>
                <Link to={`/session/${session.id}`}>{session.name}</Link> <span className="hint">{label(t, "session.state", session.state)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </aside>
  );
}

// ── what was found ──────────────────────────────────────────────────────

interface Item {
  id: string;
  kind: string;
  key: string;
  name: string;
  facts: Record<string, unknown>;
  state: string;
  node: string | null;
  present: boolean;
  running: boolean;
  machine: { node: string | null; name: string };
  first_seen: string;
  leads_to: { target: string; item: string | null; name: string | null; node: string | null }[];
  suggest: { type: string; parent: string | null };
  can: { decide: boolean };
}

export function FoundPage({ machine }: { machine: string }) {
  const { t } = useI18n();
  const [show, setShow] = useState("pending");
  const list = usePoll(() => get<{ items: Item[] }>(`/api/v1/discovery?state=${show}${machine ? `&node=${machine}` : ""}`), [show, machine], 10000);
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [where, setWhere] = useState<Record<string, string>>({});
  const [names, setNames] = useState<Record<string, string>>({});
  const { run, busy, error } = useAction();
  if (!list.data || !tree.data) return <Loading of={list.error ? list : tree} />;
  const items = list.data.items;
  const nodes = tree.data.nodes.filter((node) => !node.placeholder);
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const below = (node: TreeNode, top: string): boolean => {
    let at: TreeNode | undefined = node;
    while (at) {
      if (at.id === top) return true;
      at = at.parent_id ? byId.get(at.parent_id) : undefined;
    }
    return false;
  };
  // Where an item may go: a new node under its machine or — for a site —
  // under a service there; or a node that stands for it already.
  const choices = (item: Item) => {
    const top = item.machine.node ?? "";
    const local = nodes.filter((node) => node.id !== top && below(node, top) && node.type !== "site");
    const under = item.kind === "site" ? local : [byId.get(top)].filter((node): node is TreeNode => Boolean(node));
    const leads = item.leads_to.find((lead) => lead.name)?.name;
    return [
      // Under what its proxy leads to, wherever that ends up on the map.
      ...(item.kind === "site" && leads ? [{ value: "auto", label: t("found.newUnder", { name: leads }) }] : []),
      ...under.map((node) => ({ value: `new:${node.id}`, label: t("found.newUnder", { name: node.name ?? "" }) })),
      ...(item.kind === "site" ? [] : local.map((node) => ({ value: `tie:${node.id}`, label: t("found.isNode", { name: node.name ?? "" }) }))),
    ];
  };
  const chosen = (item: Item): string => where[item.id] ?? (choices(item)[0]?.value ?? "");
  const toggle = (id: string) => {
    const next = new Set(picked);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setPicked(next);
  };
  const selected = items.filter((item) => picked.has(item.id) && item.can.decide);
  const done = () => {
    setPicked(new Set());
    list.reload();
    tree.reload();
  };
  const confirm = () =>
    run(async () => {
      const body = selected.map((item) => {
        const [how, node] = chosen(item).split(":");
        const name = names[item.id]?.trim();
        return how === "tie" ? { id: item.id, node } : { id: item.id, parent: how === "new" ? node : undefined, name: name || undefined };
      });
      await post("/api/v1/discovery/confirm", { items: body });
      done();
    });
  const setAside = (action: "ignore" | "restore") =>
    run(async () => {
      await post(`/api/v1/discovery/${action}`, { ids: selected.map((item) => item.id) });
      done();
    });
  const machines = [...new Set(items.map((item) => item.machine.name))];
  return (
    <>
      <TreeViews current="found" pending={show === "pending" ? items.length : undefined} />
      <p className="hint">{t("found.intro")}</p>
      <section className="card">
        <div className="actions wrap">
          <Select
            value={show}
            onChange={(next) => {
              setShow(next);
              setPicked(new Set());
            }}
            options={["pending", "ignored", "bound"].map((state) => ({ value: state, label: label(t, "found.state", state) }))}
          />
          {machine && <Link to="/found">{t("found.allMachines")}</Link>}
          {show === "pending" && (
            <>
              <Button kind="primary" disabled={busy || selected.length === 0} onClick={confirm}>
                {t("found.confirm", { count: selected.length })}
              </Button>
              <Button disabled={busy || selected.length === 0} onClick={() => setAside("ignore")}>
                {t("found.ignore")}
              </Button>
            </>
          )}
          {show === "ignored" && (
            <Button disabled={busy || selected.length === 0} onClick={() => setAside("restore")}>
              {t("found.restore")}
            </Button>
          )}
        </div>
        <ErrorText error={error} />
        {items.length === 0 && <p className="muted">{label(t, "found.none", show)}</p>}
        {machines.map((name) => (
          <div key={name}>
            <h3>{name}</h3>
            <table data-testid="found-items">
              <tbody>
                {items
                  .filter((item) => item.machine.name === name)
                  .map((item) => (
                    <tr key={item.id}>
                      <td>{show !== "bound" && item.can.decide && <input type="checkbox" aria-label={item.name} checked={picked.has(item.id)} onChange={() => toggle(item.id)} />}</td>
                      <td>
                        <span className="badge">{label(t, "map.kind", item.kind)}</span>
                      </td>
                      <td>
                        {show === "pending" && item.can.decide && !chosen(item).startsWith("tie:") ? (
                          <TextInput value={names[item.id] ?? item.name} onChange={(name) => setNames({ ...names, [item.id]: name })} />
                        ) : item.node ? (
                          <Link to={`/node/${item.node}`}>{item.name}</Link>
                        ) : (
                          item.name
                        )}
                      </td>
                      <td>
                        <span className="hint">{factsLine(item.kind, item.facts)}</span>
                        {item.leads_to.some((lead) => lead.name) && (
                          <span className="hint">
                            {" "}
                            ·{" "}
                            {t("found.leadsTo", {
                              names: item.leads_to
                                .filter((lead) => lead.name)
                                .map((lead) => lead.name)
                                .join(", "),
                            })}
                          </span>
                        )}
                      </td>
                      <td>{show === "pending" && item.can.decide && (choices(item).length > 0 ? <Select value={chosen(item)} onChange={(value) => setWhere({ ...where, [item.id]: value })} options={choices(item)} /> : <span className="hint">{t("found.nowhere")}</span>)}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        ))}
      </section>
    </>
  );
}

// ── incidents ───────────────────────────────────────────────────────────

interface Incident {
  id: string;
  title: string;
  status: string;
  severity: string;
  owner: { id: string; name: string | null } | null;
  summary: string;
  opened_by: string;
  opened_at: string;
  closed_at: string | null;
  updated_at: string;
  firing: number;
  nodes: { id: string; name: string }[];
  updates?: { at: string; by: string; text: string; status: string | null }[];
  alerts?: { id: string; title: string; severity: string; state: string; node_name: string | null; source: string; description: string; url: string; count: number; first_at: string; resolved_at: string | null }[];
  can?: { change: boolean };
}

interface FiringAlert {
  id: string;
  title: string;
  severity: string;
  node: { id: string; name: string };
  source: string;
  url: string;
  count: number;
  first_at: string;
  incident: string | null;
}

export function IncidentsPage() {
  const { t } = useI18n();
  const [show, setShow] = useState("open");
  const [opening, setOpening] = useState(false);
  const list = usePoll(() => get<{ incidents: Incident[]; alerts: FiringAlert[] }>(`/api/v1/incidents?show=${show}`), [show], 10000);
  return (
    <>
      <div className="actions spread">
        <h1>{t("incident.title")}</h1>
        <Button kind="primary" onClick={() => setOpening(true)}>
          {t("incident.open")}
        </Button>
      </div>
      <p className="hint">{t("incident.intro")}</p>
      <section className="card">
        <Select
          value={show}
          onChange={setShow}
          options={[
            { value: "open", label: t("incident.showOpen") },
            { value: "all", label: t("incident.showAll") },
          ]}
        />
        {!list.data ? (
          <Loading of={list} />
        ) : list.data.incidents.length === 0 ? (
          <p className="muted">{t("incident.none")}</p>
        ) : (
          <table data-testid="incidents">
            <thead>
              <tr>
                <th>{t("incident.what")}</th>
                <th>{t("incident.status")}</th>
                <th>{t("incident.about")}</th>
                <th>{t("incident.owner")}</th>
                <th>{t("incident.opened")}</th>
              </tr>
            </thead>
            <tbody>
              {list.data.incidents.map((incident) => (
                <tr key={incident.id}>
                  <td>
                    <Link to={`/incidents/${incident.id}`}>{incident.title}</Link> {incident.severity && <span className="badge">{incident.severity}</span>}
                    {incident.firing > 0 && <span className="badge drift">{t("incident.firing", { count: incident.firing })}</span>}
                  </td>
                  <td>
                    <span className={`badge incident-${incident.status}`}>{label(t, "incident.state", incident.status)}</span>
                  </td>
                  <td>{incident.nodes.map((node) => node.name).join(", ")}</td>
                  <td>{incident.owner?.name ?? <span className="muted">{t("work.nobody")}</span>}</td>
                  <td>
                    <Time at={incident.opened_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {list.data && list.data.alerts.length > 0 && (
        <section className="card">
          <h2>{t("alert.firing")}</h2>
          <table data-testid="alerts">
            <tbody>
              {list.data.alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    {alert.title} {alert.severity && <span className="badge">{alert.severity}</span>}
                  </td>
                  <td>
                    <Link to={`/node/${alert.node.id}`}>{alert.node.name}</Link>
                  </td>
                  <td className="hint">
                    {alert.source} · <Time at={alert.first_at} />
                    {alert.count > 1 && ` · ×${alert.count}`}
                  </td>
                  <td>{alert.incident && <Link to={`/incidents/${alert.incident}`}>{t("alert.itsIncident")}</Link>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {opening && <OpenIncident onClose={() => setOpening(false)} />}
    </>
  );
}

function NodeChoice({ value, onChange }: { value: string; onChange: (node: string) => void }) {
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const nodes = (tree.data?.nodes ?? []).filter((node) => !node.placeholder);
  useEffect(() => {
    if (!value && nodes[0]) onChange(nodes[0].id);
  });
  return <Select value={value} onChange={onChange} options={nodes.map((node) => ({ value: node.id, label: node.name ?? "" }))} />;
}

function OpenIncident({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const [title, setTitle] = useState("");
  const [node, setNode] = useState("");
  const [severity, setSeverity] = useState("");
  const [said, setSaid] = useState("");
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("incident.open")} onClose={onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          let made: { id: string } | undefined;
          if ((await run(async () => (made = await post("/api/v1/incidents", { title, node, severity, text: said })))) && made) navigate(`/incidents/${made.id}`);
        }}
      >
        <Field label={t("incident.what")}>
          <TextInput value={title} onChange={setTitle} required autoFocus />
        </Field>
        <Field label={t("incident.aboutNode")}>
          <NodeChoice value={node} onChange={setNode} />
        </Field>
        <Field label={t("incident.severity")} hint={t("incident.severityHint")}>
          <TextInput value={severity} onChange={setSeverity} />
        </Field>
        <Field label={t("incident.known")}>
          <textarea rows={4} value={said} onChange={(event) => setSaid(event.target.value)} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy || !node}>
            {t("incident.open")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function IncidentPage({ id }: { id: string }) {
  const { t } = useI18n();
  const loaded = usePoll(() => get<Incident>(`/api/v1/incidents/${id}`), [id], 8000);
  const subjects = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const [said, setSaid] = useState("");
  const [summary, setSummary] = useState("");
  const { run, busy, error } = useAction();
  if (!loaded.data) {
    return (
      <>
        <Loading of={loaded} />
        <p>
          <Link to="/incidents">{t("incident.title")}</Link>
        </p>
      </>
    );
  }
  const incident = loaded.data;
  const change = (body: Record<string, unknown>) =>
    run(async () => {
      await patch(`/api/v1/incidents/${id}`, body);
      setSaid("");
      loaded.reload();
    });
  const people = (subjects.data?.accounts ?? []).filter((account) => account.status === "active");
  const closed = incident.status === "closed";
  return (
    <div data-testid="incident">
      <p className="hint">
        <Link to="/incidents">{t("incident.title")}</Link>
      </p>
      <h1>
        {incident.title} <span className={`badge incident-${incident.status}`}>{label(t, "incident.state", incident.status)}</span> {incident.severity && <span className="badge">{incident.severity}</span>}
      </h1>
      <p className="hint">
        {t("incident.openedBy", { name: incident.opened_by })} <Time at={incident.opened_at} /> ·{" "}
        {incident.nodes.map((node, index) => (
          <span key={node.id}>
            {index > 0 && ", "}
            <Link to={`/node/${node.id}/activity`}>{node.name}</Link>
          </span>
        ))}
        {incident.closed_at && (
          <>
            {" "}
            · {t("incident.closedAt")} <Time at={incident.closed_at} />
          </>
        )}
      </p>
      {incident.summary && (
        <section className="card">
          <h2>{t("incident.summary")}</h2>
          <pre className="prose">{incident.summary}</pre>
        </section>
      )}
      {(incident.alerts ?? []).length > 0 && (
        <section className="card">
          <h2>{t("incident.alerts")}</h2>
          <table data-testid="incident-alerts">
            <tbody>
              {incident.alerts!.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <span className={`badge alert-${alert.state}`}>{label(t, "alert.state", alert.state)}</span> {alert.title}
                    {alert.description && <div className="hint">{alert.description}</div>}
                  </td>
                  <td className="hint">
                    {alert.node_name} · {alert.source}
                    {alert.count > 1 && ` · ×${alert.count}`}
                  </td>
                  <td>
                    <Time at={alert.first_at} />
                  </td>
                  <td>{alert.url && <span className="hint">{alert.url}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      <section className="card">
        <h2>{t("incident.said")}</h2>
        {(incident.updates ?? []).length === 0 && <p className="muted">{t("incident.nothingSaid")}</p>}
        <ul className="plain" data-testid="incident-updates">
          {(incident.updates ?? []).map((update, index) => (
            <li key={index}>
              <span className="hint">
                <Time at={update.at} /> · {update.by}
              </span>{" "}
              {update.status && <span className={`badge incident-${update.status}`}>{label(t, "incident.state", update.status)}</span>} {update.text}
            </li>
          ))}
        </ul>
        {incident.can?.change && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (said.trim()) void change({ text: said });
            }}
          >
            <Field label={t("incident.say")}>
              <textarea rows={3} value={said} onChange={(event) => setSaid(event.target.value)} />
            </Field>
            <ErrorText error={error} />
            <div className="actions wrap">
              <Button type="submit" kind="primary" disabled={busy || !said.trim()}>
                {t("incident.sayIt")}
              </Button>
              {incident.status === "open" && (
                <Button disabled={busy} onClick={() => change({ status: "mitigated", text: said })}>
                  {t("incident.mitigate")}
                </Button>
              )}
              {closed && (
                <Button disabled={busy} onClick={() => change({ status: "open", text: said })}>
                  {t("incident.reopen")}
                </Button>
              )}
              <Select
                value={incident.owner?.id ?? ""}
                onChange={(owner) => change({ owner: owner || null })}
                options={[{ value: "", label: t("incident.noOwner") }, ...people.map((person) => ({ value: person.id, label: person.display_name }))]}
              />
            </div>
          </form>
        )}
      </section>
      {incident.can?.change && !closed && (
        <section className="card">
          <h2>{t("incident.close")}</h2>
          <Field label={t("incident.summary")} hint={t("incident.summaryHint")}>
            <textarea rows={4} value={summary} onChange={(event) => setSummary(event.target.value)} />
          </Field>
          <Button disabled={busy} onClick={() => change({ status: "closed", summary, text: said })}>
            {t("incident.close")}
          </Button>
        </section>
      )}
    </div>
  );
}

// ── administration: where alerts come from, content packs ───────────────

interface Source {
  id: string;
  name: string;
  node: string | null;
  node_name: string | null;
  open_incident: boolean;
  last_at: string | null;
  firing: number;
  unmatched: number;
}

export function AlertSources() {
  const { t } = useI18n();
  const list = useLoad(() => get<{ sources: Source[]; unmatched: { id: string; title: string; source: string; severity: string; last_at: string; labels: Record<string, string> }[]; address: string }>("/api/v1/admin/alert-sources"), []);
  const [name, setName] = useState("");
  const [node, setNode] = useState("");
  const [incident, setIncident] = useState(true);
  const [made, setMade] = useState<{ token: string; address: string } | null>(null);
  const { run, busy, error } = useAction();
  if (!list.data) return <Loading of={list} />;
  return (
    <>
      <section className="card">
        <h2>{t("alert.sources")}</h2>
        <p className="hint">{t("alert.sourcesIntro")}</p>
        {list.data.sources.length === 0 ? (
          <p className="muted">{t("alert.noSources")}</p>
        ) : (
          <table data-testid="alert-sources">
            <thead>
              <tr>
                <th>{t("alert.sourceName")}</th>
                <th>{t("alert.defaultNode")}</th>
                <th>{t("alert.opensIncident")}</th>
                <th>{t("alert.nowFiring")}</th>
                <th>{t("alert.lastHeard")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.data.sources.map((source) => (
                <tr key={source.id}>
                  <td>{source.name}</td>
                  <td>{source.node_name ?? "—"}</td>
                  <td>{source.open_incident ? t("common.yes") : t("common.no")}</td>
                  <td>{source.firing}</td>
                  <td>
                    <Time at={source.last_at} />
                  </td>
                  <td>
                    <ConfirmButton title={t("alert.removeSource")} message={t("alert.removeSourceConfirm", { name: source.name })} confirmLabel={t("alert.removeSource")} kind="danger" action={() => del(`/api/v1/admin/alert-sources/${source.id}`).then(list.reload)}>
                      {t("alert.removeSource")}
                    </ConfirmButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <form
          className="row"
          onSubmit={async (event) => {
            event.preventDefault();
            let created: { token: string; address: string } | undefined;
            if ((await run(async () => (created = await post("/api/v1/admin/alert-sources", { name, node: node || null, open_incident: incident })))) && created) {
              setMade(created);
              setName("");
              list.reload();
            }
          }}
        >
          <Field label={t("alert.sourceName")}>
            <TextInput value={name} onChange={setName} required />
          </Field>
          <Field label={t("alert.defaultNode")} hint={t("alert.defaultNodeHint")}>
            <NodeOrNone value={node} onChange={setNode} />
          </Field>
          <label>
            <input type="checkbox" checked={incident} onChange={(event) => setIncident(event.target.checked)} /> {t("alert.opensIncident")}
          </label>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("alert.addSource")}
          </Button>
        </form>
        <ErrorText error={error} />
      </section>
      {list.data.unmatched.length > 0 && (
        <section className="card">
          <h2>{t("alert.unmatched")}</h2>
          <p className="hint">{t("alert.unmatchedHint")}</p>
          <ul className="plain" data-testid="alerts-unmatched">
            {list.data.unmatched.map((alert) => (
              <li key={alert.id}>
                {alert.title}{" "}
                <span className="hint">
                  {alert.source} · {Object.entries(alert.labels).map(([key, value]) => `${key}=${value}`).join(" ")} · <Time at={alert.last_at} />
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {made && (
        <Dialog title={t("alert.sourceMade")} onClose={() => setMade(null)} wide>
          <p>{t("alert.sourceMadeHint")}</p>
          <Field label={t("alert.address")}>
            <Copyable text={made.address} />
          </Field>
          <Field label={t("alert.token")}>
            <Copyable text={made.token} />
          </Field>
          <pre className="prose">{`curl -X POST ${made.address} \\\n  -H "Authorization: Bearer ${made.token}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"title": "Disk almost full", "status": "firing", "node": "<a node's name>"}'`}</pre>
          <div className="actions">
            <Button kind="primary" onClick={() => setMade(null)}>
              {t("common.close")}
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}

function NodeOrNone({ value, onChange }: { value: string; onChange: (node: string) => void }) {
  const { t } = useI18n();
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const nodes = (tree.data?.nodes ?? []).filter((node) => !node.placeholder);
  return <Select value={value} onChange={onChange} options={[{ value: "", label: t("alert.noNode") }, ...nodes.map((node) => ({ value: node.id, label: node.name ?? "" }))]} />;
}

interface PackTemplate {
  key: string;
  name: string;
  description: string;
  params: { key: string; label: string; default: string }[];
  nodes: { ref: string; type: string; name: string; parent: string; manual: boolean; memory: number; deploy: { deploy: string[]; before: string[]; health: string[]; rollback: string[] } | null }[];
  edges: { from: string; to: string; type: string }[];
}

interface PackInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  license: string;
  node_types: { key: string }[];
  edge_types: { key: string }[];
  risk_rules: { name: string; patterns: string[] }[];
  templates: PackTemplate[];
  sha256?: string;
  installed_by?: string;
  installed_at?: string;
}

/** All of what a pack holds, for whoever is about to install it. */
function PackContents({ pack }: { pack: PackInfo }) {
  const { t } = useI18n();
  return (
    <div data-testid="pack-contents">
      <p>
        <strong>{pack.name}</strong> {pack.version} <span className="hint">{[pack.id, pack.author, pack.license].filter(Boolean).join(" · ")}</span>
      </p>
      {pack.description && <p>{pack.description}</p>}
      <ul className="plain">
        <li>
          {t("pack.nodeTypes")}: {pack.node_types.map((kind) => kind.key).join(", ") || "—"}
        </li>
        <li>
          {t("pack.edgeTypes")}: {pack.edge_types.map((kind) => kind.key).join(", ") || "—"}
        </li>
        <li>
          {t("pack.riskRules")}: {pack.risk_rules.map((rule) => `${rule.name}: ${rule.patterns.join(", ")}`).join("; ") || "—"}
        </li>
      </ul>
      {pack.templates.map((template) => (
        <div key={template.key}>
          <h3>{template.name}</h3>
          <ul className="plain">
            {template.nodes.map((node) => (
              <li key={node.ref}>
                <span className="node-type">{node.type}</span> {node.name}
                {node.parent && <span className="hint"> ← {node.parent}</span>}
                {node.manual && <span className="badge">{t("pack.hasPage")}</span>}
                {node.memory > 0 && <span className="badge">{t("pack.hasMemory", { count: node.memory })}</span>}
                {node.deploy && (
                  <div className="warning">
                    {t("pack.deploysWith")} <code>{node.deploy.deploy.join(" ")}</code>
                    {[node.deploy.before, node.deploy.health, node.deploy.rollback]
                      .filter((argv) => argv.length > 0)
                      .map((argv) => (
                        <div key={argv.join(" ")}>
                          <code>{argv.join(" ")}</code>
                        </div>
                      ))}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

export function PacksAdmin() {
  const { t } = useI18n();
  const list = useLoad(() => get<{ packs: PackInfo[] }>("/api/v1/packs"), []);
  const [content, setContent] = useState("");
  const [read, setRead] = useState<{ pack: PackInfo | null; problems: string[]; installed: string | null } | null>(null);
  const { run, busy, error } = useAction();
  if (!list.data) return <Loading of={list} />;
  return (
    <>
      <section className="card">
        <h2>{t("pack.title")}</h2>
        <p className="hint">{t("pack.intro")}</p>
        {list.data.packs.length === 0 ? (
          <p className="muted">{t("pack.none")}</p>
        ) : (
          <table data-testid="packs">
            <tbody>
              {list.data.packs.map((pack) => (
                <tr key={pack.id}>
                  <td>
                    <strong>{pack.name}</strong> {pack.version}
                    <div className="hint">{pack.description}</div>
                  </td>
                  <td className="hint">
                    {t("pack.templates", { count: pack.templates.length })} · {pack.installed_by} · <Time at={pack.installed_at ?? null} />
                  </td>
                  <td>
                    <ConfirmButton title={t("pack.remove")} message={t("pack.removeConfirm", { name: pack.name })} confirmLabel={t("pack.remove")} kind="danger" action={() => del(`/api/v1/admin/packs/${pack.id}`).then(list.reload)}>
                      {t("pack.remove")}
                    </ConfirmButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="card">
        <h2>{t("pack.install")}</h2>
        <Field label={t("pack.file")} hint={t("pack.fileHint")}>
          <textarea
            rows={10}
            value={content}
            data-testid="pack-text"
            onChange={(event) => {
              setContent(event.target.value);
              setRead(null);
            }}
          />
        </Field>
        <input
          type="file"
          accept=".toml,.json,text/plain,application/json"
          onChange={async (event) => {
            const file = event.target.files?.[0];
            if (file) {
              setContent(await file.text());
              setRead(null);
            }
          }}
        />
        <ErrorText error={error} />
        <div className="actions">
          <Button disabled={busy || !content.trim()} onClick={() => run(async () => setRead(await post("/api/v1/admin/packs/inspect", { content })))}>
            {t("pack.read")}
          </Button>
        </div>
        {read && (
          <>
            {read.problems.length > 0 && (
              <ul className="error" data-testid="pack-problems">
                {read.problems.map((problem) => (
                  <li key={problem}>{problem}</li>
                ))}
              </ul>
            )}
            {read.pack && <PackContents pack={read.pack} />}
            {read.pack && read.problems.length === 0 && (
              <div className="actions">
                {read.installed && <span className="hint">{t("pack.replaces", { version: read.installed })}</span>}
                <Button
                  kind="primary"
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      await post("/api/v1/admin/packs", { content });
                      setContent("");
                      setRead(null);
                      list.reload();
                    })
                  }
                >
                  {t("pack.installIt")}
                </Button>
              </div>
            )}
          </>
        )}
      </section>
    </>
  );
}

/** On a node: make nodes below it from a pack's template. */
export function FromTemplate({ node, onDone }: { node: { id: string; name?: string }; onDone: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const list = useLoad(() => (open ? get<{ packs: PackInfo[] }>("/api/v1/packs") : Promise.resolve(null)), [open]);
  const all = (list.data?.packs ?? []).flatMap((pack) => pack.templates.map((template) => ({ pack, template, id: `${pack.id}/${template.key}` })));
  const [which, setWhich] = useState("");
  const [params, setParams] = useState<Record<string, string>>({});
  const [made, setMade] = useState<{ nodes: { name: string }[]; pages: { published: number; drafted: number }; memory: { in_effect: number; proposed: number }; skipped: string[] } | null>(null);
  const { run, busy, error } = useAction();
  const chosen = all.find((candidate) => candidate.id === (which || all[0]?.id));
  const close = () => {
    setOpen(false);
    setMade(null);
    if (made) onDone();
  };
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t("pack.fromTemplate")}</Button>
      {open && (
        <Dialog title={t("pack.fromTemplateTitle", { name: node.name ?? "" })} onClose={close} wide>
          {made ? (
            <div data-testid="template-made">
              <p>{t("pack.made", { names: made.nodes.map((created) => created.name).join(", ") })}</p>
              {made.pages.drafted + made.memory.proposed > 0 && <p className="hint">{t("pack.madeWaits", { pages: made.pages.drafted, entries: made.memory.proposed })}</p>}
              {made.skipped.map((line) => (
                <p key={line} className="error">
                  {line}
                </p>
              ))}
              <div className="actions">
                <Button kind="primary" onClick={close}>
                  {t("common.close")}
                </Button>
              </div>
            </div>
          ) : all.length === 0 ? (
            <>
              <p>{list.loading ? t("common.loading") : t("pack.noTemplates")}</p>
              <div className="actions">
                <Button onClick={close}>{t("common.close")}</Button>
              </div>
            </>
          ) : (
            <form
              onSubmit={async (event) => {
                event.preventDefault();
                if (!chosen) return;
                const body = { pack: chosen.pack.id, template: chosen.template.key, params: Object.fromEntries(chosen.template.params.map((param) => [param.key, params[param.key] ?? param.default])) };
                await run(async () => setMade(await post(`/api/v1/nodes/${node.id}/from-template`, body)));
              }}
            >
              <Field label={t("pack.template")}>
                <Select value={chosen?.id ?? ""} onChange={setWhich} options={all.map((candidate) => ({ value: candidate.id, label: `${candidate.template.name} (${candidate.pack.name})` }))} />
              </Field>
              {chosen?.template.params.map((param) => (
                <Field key={param.key} label={param.label || param.key}>
                  <TextInput value={params[param.key] ?? param.default} onChange={(value) => setParams({ ...params, [param.key]: value })} required />
                </Field>
              ))}
              {chosen && <PackContents pack={{ ...chosen.pack, templates: [chosen.template], node_types: [], edge_types: [], risk_rules: [] }} />}
              <ErrorText error={error} />
              <div className="actions">
                <Button onClick={close}>{t("common.cancel")}</Button>
                <Button type="submit" kind="primary" disabled={busy}>
                  {t("pack.make")}
                </Button>
              </div>
            </form>
          )}
        </Dialog>
      )}
    </>
  );
}

/** On a node: what is below it as a file, and a file read back. */
export function TreeFile({ node, canManage, onDone }: { node: { id: string }; canManage: boolean; onDone: () => void }) {
  const { t } = useI18n();
  const [mode, setMode] = useState<"export" | "import" | null>(null);
  const exported = useLoad(() => (mode === "export" ? get<{ nodes: number; content: string }>(`/api/v1/nodes/${node.id}/tree-file`) : Promise.resolve(null)), [mode, node.id]);
  const [content, setContent] = useState("");
  const [plan, setPlan] = useState<{ applied: boolean; create: string[]; update: { path: string; fields: string[] }[]; unchanged: number; edges: string[]; problems: string[] } | null>(null);
  const { run, busy, error } = useAction();
  const close = () => {
    setMode(null);
    setPlan(null);
  };
  const read = (dry: boolean) =>
    run(async () => {
      const result = await post(`/api/v1/nodes/${node.id}/tree-file${dry ? "?dry_run=true" : ""}`, { content });
      setPlan(result);
      if (result.applied) onDone();
    });
  return (
    <>
      <Button onClick={() => setMode("export")}>{t("treefile.export")}</Button>
      {canManage && <Button onClick={() => setMode("import")}>{t("treefile.import")}</Button>}
      {mode === "export" && (
        <Dialog title={t("treefile.export")} onClose={close} wide>
          <p className="hint">{t("treefile.exportHint")}</p>
          {exported.data ? (
            <>
              <Copyable text={exported.data.content} />
              <pre className="prose" data-testid="tree-file">
                {exported.data.content}
              </pre>
            </>
          ) : (
            <Loading of={exported} />
          )}
        </Dialog>
      )}
      {mode === "import" && (
        <Dialog title={t("treefile.import")} onClose={close} wide>
          <p className="hint">{t("treefile.importHint")}</p>
          <textarea
            rows={12}
            value={content}
            data-testid="tree-file-text"
            onChange={(event) => {
              setContent(event.target.value);
              setPlan(null);
            }}
          />
          <ErrorText error={error} />
          {plan && (
            <div data-testid="tree-file-plan">
              {plan.problems.length > 0 && (
                <ul className="error">
                  {plan.problems.map((problem) => (
                    <li key={problem}>{problem}</li>
                  ))}
                </ul>
              )}
              <p>{plan.applied ? t("treefile.done") : t("treefile.would")}</p>
              <ul className="plain">
                <li>{t("treefile.create", { count: plan.create.length, paths: plan.create.slice(0, 20).join(", ") })}</li>
                <li>{t("treefile.update", { count: plan.update.length, paths: plan.update.slice(0, 20).map((change) => change.path).join(", ") })}</li>
                <li>{t("treefile.edges", { count: plan.edges.length })}</li>
                <li>{t("treefile.unchanged", { count: plan.unchanged })}</li>
              </ul>
            </div>
          )}
          <div className="actions">
            <Button onClick={close}>{t("common.close")}</Button>
            <Button disabled={busy || !content.trim()} onClick={() => read(true)}>
              {t("treefile.look")}
            </Button>
            <Button kind="primary" disabled={busy || !plan || plan.applied || plan.problems.length > 0} onClick={() => read(false)}>
              {t("treefile.apply")}
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}

/** On a machine's node: the files it is asked to keep an eye on. */
export function WatchedFiles({ node }: { node: { id: string } }) {
  const { t } = useI18n();
  const path = `/api/v1/nodes/${node.id}/watch`;
  const loaded = usePoll(() => get<{ machine: boolean; watching?: string; files: { path: string; changed_at: string | null; sha256: string | null; error: string | null }[]; can: { change: boolean } }>(path), [node.id], 15000);
  const [editing, setEditing] = useState<string | null>(null);
  const { run, busy, error } = useAction();
  if (!loaded.data?.machine) return null;
  const { files, can, watching } = loaded.data;
  return (
    <section className="card" data-testid="watched-files">
      <div className="actions spread">
        <h2>{t("watch.title")}</h2>
        {can.change && <Button onClick={() => setEditing(files.map((file) => file.path).join("\n"))}>{t("watch.edit")}</Button>}
      </div>
      <p className="hint">{t("watch.intro")}</p>
      {watching === "off" && files.length > 0 && <p className="warning">{t("watch.off")}</p>}
      {files.length === 0 ? (
        <p className="muted">{t("watch.none")}</p>
      ) : (
        <table>
          <tbody>
            {files.map((file) => (
              <tr key={file.path}>
                <td>
                  <code>{file.path}</code>
                </td>
                <td>{file.error ? <span className="error">{file.error}</span> : file.sha256 ? <code>{file.sha256.slice(0, 12)}</code> : <span className="muted">{t("watch.notYet")}</span>}</td>
                <td>
                  {file.changed_at && (
                    <span className="hint">
                      {t("watch.changed")} <Time at={file.changed_at} />
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {editing !== null && (
        <Dialog title={t("watch.edit")} onClose={() => setEditing(null)}>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              const list = editing
                .split("\n")
                .map((line) => line.trim())
                .filter(Boolean);
              if (await run(() => put(path, { files: list }))) {
                setEditing(null);
                loaded.reload();
              }
            }}
          >
            <Field label={t("watch.files")} hint={t("watch.filesHint")}>
              <textarea rows={6} value={editing} onChange={(event) => setEditing(event.target.value)} />
            </Field>
            <ErrorText error={error} />
            <div className="actions">
              <Button onClick={() => setEditing(null)}>{t("common.cancel")}</Button>
              <Button type="submit" kind="primary" disabled={busy}>
                {t("common.save")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </section>
  );
}
