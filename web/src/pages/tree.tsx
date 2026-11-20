// The tree, and everything that hangs on a node: its attributes, who may do
// what on it, what an AI may do, and its history.
import { useMemo, useState } from "react";

import { type EventRow, type Grant, type Registry, type Subjects, type Tree, type TreeNode, del, get, patch, post, put } from "../api";
import type { Session } from "../app";
import { label, useI18n } from "../i18n";
import { SecretsTab } from "./secrets";
import { DeliveryTab, VersionChanges } from "./delivery";
import { DeployTab, OperationsTab } from "./operations";
import { Tasks } from "./automation";
import { SessionsTab } from "./sessions";
import { FromTemplate, TreeFile, TreeViews, WatchedFiles } from "./map";
import { MemoryTab } from "./memory";
import { ActivityTab } from "./timeline";
import { Button, ConfirmButton, EffectBadge, ErrorText, Field, Link, Loading, Select, Tabs, TextInput, Time, navigate, useAction, useLoad, usePoll } from "../ui";
import { type Agent, AgentTab } from "./agent";
import { Entrance, entranceOf } from "./browser";

interface Environment {
  key: string;
  name: string;
  is_production: boolean;
}

interface Context {
  session: Session;
  tree: Tree;
  registry: Registry;
  environments: Environment[];
  byId: Map<string, TreeNode>;
  /** The agents on nodes the person may see, by node. */
  agents: Map<string, Agent>;
  reload: () => void;
}

export function TreePage({ session, path }: { session: Session; path: string }) {
  const { t } = useI18n();
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const registry = useLoad(() => get<Registry>("/api/v1/registry"), []);
  const environments = useLoad(() => get<{ environments: Environment[] }>("/api/v1/environments"), []);
  const byId = useMemo(() => new Map((tree.data?.nodes ?? []).map((node) => [node.id, node])), [tree.data]);
  const agentList = usePoll(() => get<{ agents: Agent[] }>("/api/v1/agents"), [], 10000);
  const agents = useMemo(() => new Map((agentList.data?.agents ?? []).map((agent) => [agent.node_id, agent])), [agentList.data]);

  if (!tree.data || !registry.data || !environments.data) {
    return <Loading of={tree.error ? tree : registry.error ? registry : environments} />;
  }
  if (tree.data.nodes.length === 0) return <p className="muted">{t("tree.nothingVisible")}</p>;

  const [, , nodeId, tab] = path.split("/");
  const fallback = byId.get(tree.data.root)?.placeholder === false ? tree.data.root : tree.data.nodes.find((node) => !node.placeholder)?.id;
  const selected = (nodeId && byId.get(nodeId)?.placeholder === false ? nodeId : fallback) ?? "";
  const context: Context = {
    session,
    tree: tree.data,
    registry: registry.data,
    environments: environments.data.environments,
    byId,
    agents,
    reload: () => {
      tree.reload();
      agentList.reload();
    },
  };
  const node = byId.get(selected);
  return (
    <>
      <TreeViews current="tree" />
      <div className="split">
      <aside className="tree" aria-label={t("nav.tree")}>
        <Branch context={context} parent={null} selected={selected} />
      </aside>
      <section>{node && <NodePanel key={node.id} context={context} node={node} tab={tab ?? "overview"} />}</section>
      </div>
    </>
  );
}

function Branch({ context, parent, selected }: { context: Context; parent: string | null; selected: string }) {
  const { t } = useI18n();
  const children = context.tree.nodes.filter((node) => node.parent_id === parent || (parent === null && !context.byId.has(node.parent_id ?? "")));
  if (children.length === 0) return null;
  return (
    <ul>
      {children.map((node) => {
        const production = context.environments.some((env) => env.key === node.environment && env.is_production);
        const agent = context.agents.get(node.id);
        return (
          <li key={node.id}>
            {node.placeholder ? (
              <span className="muted">{t("tree.hidden")}</span>
            ) : (
              <Link to={`/node/${node.id}`} current={node.id === selected}>
                {agent && agent.status !== "revoked" && <span className={`dot agent-${agent.status}`} title={t(`agent.status.${agent.status}`)} />}
                <span className="node-type">{label(t, "nodeType", node.type ?? "")}</span> {node.name}
                {production && <span className="badge production">{t("tree.production")}</span>}
                {node.status && node.status !== "live" && <span className="badge">{label(t, "status", node.status)}</span>}
              </Link>
            )}
            <Branch context={context} parent={node.id} selected={selected} />
          </li>
        );
      })}
    </ul>
  );
}

function NodePanel({ context, node, tab }: { context: Context; node: TreeNode; tab: string }) {
  const { t } = useI18n();
  const base = `/node/${node.id}`;
  const machine = context.registry.node_types.some((kind) => kind.key === node.type && kind.hosts_agent);
  const tabs = [
    { id: "overview", label: t("node.overview"), to: base },
    ...(machine ? [{ id: "machine", label: t("node.machine"), to: `${base}/machine` }] : []),
    { id: "activity", label: t("node.activity"), to: `${base}/activity` },
    { id: "sessions", label: t("node.sessions"), to: `${base}/sessions` },
    { id: "delivery", label: t("node.delivery"), to: `${base}/delivery` },
    { id: "memory", label: t("node.memory"), to: `${base}/memory` },
    { id: "operations", label: t("node.operations"), to: `${base}/operations` },
    { id: "deploy", label: t("node.deploy"), to: `${base}/deploy` },
    { id: "secrets", label: t("node.secrets"), to: `${base}/secrets` },
    ...(node.can?.grant_manage ? [{ id: "permissions", label: t("node.permissions"), to: `${base}/permissions` }] : []),
    { id: "simulate", label: t("node.simulate"), to: `${base}/simulate` },
    ...(node.can?.audit_read ? [{ id: "history", label: t("node.history"), to: `${base}/history` }] : []),
  ];
  const current = tabs.some((candidate) => candidate.id === tab) ? tab : "overview";
  return (
    <>
      <h1>
        {node.name} <span className="node-type">{label(t, "nodeType", node.type ?? "")}</span>
      </h1>
      <Tabs tabs={tabs} current={current} />
      {current === "overview" && <Overview context={context} node={node} />}
      {current === "machine" && <AgentTab node={node} onChanged={context.reload} />}
      {current === "machine" && <WatchedFiles node={node} />}
      {current === "sessions" && <SessionsTab node={node} canManage={Boolean(node.can?.node_manage)} />}
      {current === "sessions" && <Tasks node={node} />}
      {current === "activity" && <ActivityTab node={node} me={context.session.account.id} />}
      {current === "delivery" && <DeliveryTab node={node} nodeName={(id) => context.byId.get(id)?.name ?? t("tree.hidden")} />}
      {current === "memory" && <MemoryTab node={node} />}
      {current === "operations" && <OperationsTab node={node} />}
      {current === "deploy" && <DeployTab node={node} />}
      {current === "deploy" && <VersionChanges node={node} />}
      {current === "secrets" && (
        <SecretsTab node={node} agents={[...context.agents.values()]} nodeName={(id) => context.byId.get(id)?.name ?? t("tree.hidden")} />
      )}
      {current === "permissions" && <Permissions context={context} node={node} />}
      {current === "simulate" && <Simulate context={context} node={node} />}
      {current === "history" && <History context={context} node={node} />}
    </>
  );
}

// ── overview ────────────────────────────────────────────────────────────

const STATUSES = ["live", "planned", "discovered", "archived"];
const CLASSIFICATIONS = ["pii", "sensitive"];

function isBelow(context: Context, node: string, ancestor: string): boolean {
  for (let current: string | null | undefined = node; current; current = context.byId.get(current)?.parent_id) {
    if (current === ancestor) return true;
  }
  return false;
}

function Overview({ context, node }: { context: Context; node: TreeNode }) {
  const { t } = useI18n();
  const canManage = node.can?.node_manage ?? false;
  const isRoot = node.id === context.tree.root;
  const [form, setForm] = useState({
    name: node.name ?? "",
    status: node.status ?? "live",
    environment: node.environment ?? "",
    data_classification: node.data_classification ?? [],
  });
  const save = useAction();
  const [saved, setSaved] = useState(false);

  const childTypes = context.registry.node_types.filter(
    (kind) => !kind.root && (kind.allowed_parents === null || kind.allowed_parents.includes(node.type ?? "")),
  );
  const [child, setChild] = useState({ type: childTypes[0]?.key ?? "", name: "" });
  const add = useAction();

  const parents = context.tree.nodes.filter((candidate) => !candidate.placeholder && !isBelow(context, candidate.id, node.id));
  const [parent, setParent] = useState(node.parent_id ?? "");
  const move = useAction();

  const edges = context.tree.edges.filter((edge) => edge.from_node === node.id || edge.to_node === node.id);
  const others = context.tree.nodes.filter((candidate) => !candidate.placeholder && candidate.id !== node.id);
  const [edge, setEdge] = useState({ to: others[0]?.id ?? "", type: context.registry.edge_types[0]?.key ?? "" });
  const connect = useAction();

  return (
    <>
      {entranceOf(node) && (
        <section className="card">
          <h2>{t("entrance.of")}</h2>
          <p>
            <code>{entranceOf(node)}</code> <Entrance node={node} />
          </p>
        </section>
      )}
      <section className="card">
        <div className="actions spread">
          <h2>{t("node.below")}</h2>
          <div className="actions wrap">
            {canManage && <FromTemplate node={node} onDone={context.reload} />}
            <TreeFile node={node} canManage={canManage} onDone={context.reload} />
          </div>
        </div>
        <p className="hint">{t("node.belowHint")}</p>
      </section>
      <section className="card">
        <h2>{t("node.about")}</h2>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            setSaved(false);
            if (await save.run(() => patch(`/api/v1/nodes/${node.id}`, form))) {
              setSaved(true);
              context.reload();
            }
          }}
        >
          <fieldset disabled={!canManage}>
            <Field label={t("node.name")}>
              <TextInput value={form.name} onChange={(name) => setForm({ ...form, name })} required />
            </Field>
            <Field label={t("node.status")}>
              <Select
                value={form.status}
                onChange={(status) => setForm({ ...form, status })}
                options={STATUSES.map((value) => ({ value, label: label(t, "status", value) }))}
              />
            </Field>
            <Field label={t("node.environment")}>
              <Select
                value={form.environment}
                onChange={(environment) => setForm({ ...form, environment })}
                options={[{ value: "", label: t("node.noEnvironment") }, ...context.environments.map((env) => ({ value: env.key, label: env.name }))]}
              />
            </Field>
            <div className="field">
              <span className="field-label">{t("node.classification")}</span>
              {CLASSIFICATIONS.map((mark) => (
                <label key={mark} className="check">
                  <input
                    type="checkbox"
                    checked={form.data_classification.includes(mark)}
                    onChange={(event) =>
                      setForm({
                        ...form,
                        data_classification: event.target.checked
                          ? [...form.data_classification, mark]
                          : form.data_classification.filter((value) => value !== mark),
                      })
                    }
                  />
                  {mark === "pii" ? t("node.classPii") : t("node.classSensitive")}
                </label>
              ))}
              <span className="hint">{t("node.classificationHint")}</span>
            </div>
          </fieldset>
          <p>
            {t("node.aiPolicy")}: <strong>{label(t, "policy", node.effective_ai_policy ?? "off")}</strong>
            {node.ai_policy == null && <span className="muted"> {t("node.inherited")}</span>}
          </p>
          <ErrorText error={save.error} />
          {canManage && (
            <div className="actions">
              {saved && <span className="muted">{t("common.saved")}</span>}
              <Button type="submit" kind="primary" disabled={save.busy}>
                {t("common.save")}
              </Button>
            </div>
          )}
        </form>
      </section>

      {canManage && childTypes.length > 0 && (
        <section className="card">
          <h2>{t("node.addBelow")}</h2>
          <form
            className="row"
            onSubmit={async (event) => {
              event.preventDefault();
              await add.run(async () => {
                const created = await post<{ id: string }>("/api/v1/nodes", { parent_id: node.id, ...child });
                context.reload();
                navigate(`/node/${created.id}`);
              });
            }}
          >
            <Select
              value={child.type}
              onChange={(type) => setChild({ ...child, type })}
              options={childTypes.map((kind) => ({ value: kind.key, label: label(t, "nodeType", kind.key) }))}
            />
            <TextInput value={child.name} onChange={(name) => setChild({ ...child, name })} placeholder={t("node.name")} required />
            <Button type="submit" kind="primary" disabled={add.busy}>
              {t("common.add")}
            </Button>
          </form>
          <ErrorText error={add.error} />
        </section>
      )}

      <section className="card">
        <h2>{t("node.connections")}</h2>
        {edges.length === 0 && <p className="muted">{t("node.noConnections")}</p>}
        <ul className="plain">
          {edges.map((item) => {
            const outgoing = item.from_node === node.id;
            const other = context.byId.get(outgoing ? item.to_node : item.from_node);
            return (
              <li key={item.id} className="row">
                <span>
                  {outgoing ? "→" : "←"} <Link to={`/node/${other?.id}`}>{other?.name}</Link>{" "}
                  <span className="badge">{label(t, "edgeType", item.type)}</span>
                  {item.status === "planned" && <span className="badge">{label(t, "status", "planned")}</span>}
                </span>
                {canManage && (
                  <ConfirmButton
                    title={t("node.removeConnection")}
                    message={t("node.removeConnectionAsk", { name: other?.name ?? "" })}
                    confirmLabel={t("common.remove")}
                    kind="danger"
                    action={async () => {
                      await del(`/api/v1/edges/${item.id}`);
                      context.reload();
                    }}
                  >
                    {t("common.remove")}
                  </ConfirmButton>
                )}
              </li>
            );
          })}
        </ul>
        {canManage && others.length > 0 && (
          <form
            className="row"
            onSubmit={async (event) => {
              event.preventDefault();
              if (await connect.run(() => post("/api/v1/edges", { from_node: node.id, to_node: edge.to, type: edge.type }))) context.reload();
            }}
          >
            <Select
              value={edge.type}
              onChange={(type) => setEdge({ ...edge, type })}
              options={context.registry.edge_types.map((kind) => ({ value: kind.key, label: label(t, "edgeType", kind.key) }))}
            />
            <Select value={edge.to} onChange={(to) => setEdge({ ...edge, to })} options={others.map((other) => ({ value: other.id, label: other.name ?? "" }))} />
            <Button type="submit" disabled={connect.busy}>
              {t("node.connect")}
            </Button>
          </form>
        )}
        <ErrorText error={connect.error} />
      </section>

      {canManage && !isRoot && (
        <section className="card">
          <h2>{t("node.moveOrDelete")}</h2>
          <form
            className="row"
            onSubmit={async (event) => {
              event.preventDefault();
              if (await move.run(() => post(`/api/v1/nodes/${node.id}/move`, { parent_id: parent }))) context.reload();
            }}
          >
            <Select value={parent} onChange={setParent} options={parents.map((candidate) => ({ value: candidate.id, label: candidate.name ?? "" }))} />
            <Button type="submit" disabled={move.busy || parent === node.parent_id}>
              {t("node.move")}
            </Button>
          </form>
          <p className="hint">{t("node.moveHint")}</p>
          <ErrorText error={move.error} />
          <div className="actions">
            <ConfirmButton
              title={t("node.delete")}
              message={t("node.deleteAsk", { name: node.name ?? "" })}
              confirmLabel={t("node.delete")}
              kind="danger"
              action={async () => {
                await del(`/api/v1/nodes/${node.id}`);
                context.reload();
                navigate(`/node/${node.parent_id}`);
              }}
            >
              {t("node.delete")}
            </ConfirmButton>
          </div>
        </section>
      )}
    </>
  );
}

// ── permissions ─────────────────────────────────────────────────────────

const POLICIES = ["off", "read", "approval", "full"];
const EFFECTS = ["allow", "approval", "deny"];

export function subjectText(t: ReturnType<typeof useI18n>["t"], subject: Grant["subject"]): string {
  const name = subject.label ?? subject.username ?? t("grants.deleted");
  if (subject.type === "role") return t("grants.roleNamed", { name: label(t, "role", name) });
  if (subject.type === "ai_of") return t("grants.aiOf", { name });
  return subject.username && subject.username !== name ? `${name} (${subject.username})` : name;
}

function Permissions({ context, node }: { context: Context; node: TreeNode }) {
  const { t } = useI18n();
  const grants = useLoad(() => get<{ grants: Grant[] }>(`/api/v1/nodes/${node.id}/grants`), [node.id]);
  const subjects = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const isRoot = node.id === context.tree.root;
  const production = context.environments.some((env) => env.key === node.environment && env.is_production);
  const policy = useAction();
  const revoke = useAction();
  const setPolicy = (value: string | null) =>
    policy.run(async () => {
      await put(`/api/v1/nodes/${node.id}/ai-policy`, { policy: value });
      context.reload();
    });

  return (
    <>
      <section className="card">
        <h2>{t("policy.title")}</h2>
        <p className="hint">{t("policy.intro")}</p>
        <div className="choices">
          {!isRoot && (
            <Button kind={node.ai_policy == null ? "primary" : "plain"} disabled={policy.busy} onClick={() => setPolicy(null)}>
              {t("policy.inherit", { policy: label(t, "policy", context.byId.get(node.parent_id ?? "")?.effective_ai_policy ?? "off") })}
            </Button>
          )}
          {POLICIES.map((value) =>
            value === "full" && node.ai_policy !== "full" ? (
              <ConfirmButton
                key={value}
                title={t("policy.fullTitle")}
                message={production ? t("policy.fullProductionAsk", { name: node.name ?? "" }) : t("policy.fullAsk", { name: node.name ?? "" })}
                confirmLabel={t("policy.fullConfirm")}
                kind="danger"
                action={async () => {
                  await put(`/api/v1/nodes/${node.id}/ai-policy`, { policy: value });
                  context.reload();
                }}
              >
                {label(t, "policy", value)}
              </ConfirmButton>
            ) : (
              <Button key={value} kind={node.ai_policy === value ? "primary" : "plain"} disabled={policy.busy} onClick={() => setPolicy(value)}>
                {label(t, "policy", value)}
              </Button>
            ),
          )}
        </div>
        <p className="hint">{label(t, "policyHint", node.effective_ai_policy ?? "off")}</p>
        <ErrorText error={policy.error} />
      </section>

      <section className="card">
        <h2>{t("grants.title")}</h2>
        <Loading of={grants} />
        <ErrorText error={revoke.error} />
        {grants.data && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("grants.who")}</th>
                  <th>{t("grants.capability")}</th>
                  <th>{t("grants.effect")}</th>
                  <th>{t("grants.from")}</th>
                  <th>{t("grants.expires")}</th>
                  <th>{t("grants.reason")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {grants.data.grants.map((grant) => (
                  <tr key={grant.id} className={grant.expired ? "muted" : undefined}>
                    <td>{subjectText(t, grant.subject)}</td>
                    <td>{label(t, "capability", grant.capability)}</td>
                    <td>
                      <EffectBadge effect={grant.effect} />
                    </td>
                    <td>{grant.inherited ? <Link to={`/node/${grant.node_id}/permissions`}>{grant.node_name}</Link> : t("grants.here")}</td>
                    <td>{grant.expired ? t("grants.expired") : <Time at={grant.expires_at} zone={context.session.account.timezone} />}</td>
                    <td>{grant.reason}</td>
                    <td>
                      <ConfirmButton
                        title={t("grants.revoke")}
                        message={t("grants.revokeAsk", { who: subjectText(t, grant.subject), capability: label(t, "capability", grant.capability) })}
                        confirmLabel={t("grants.revoke")}
                        kind="danger"
                        action={async () => {
                          await del(`/api/v1/grants/${grant.id}`);
                          grants.reload();
                          context.reload();
                        }}
                      >
                        {t("grants.revoke")}
                      </ConfirmButton>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="hint">{t("grants.rule")}</p>
      </section>

      {subjects.data && (
        <NewGrant
          context={context}
          node={node}
          subjects={subjects.data}
          onCreated={() => {
            grants.reload();
            context.reload();
          }}
        />
      )}
      <Effective context={context} node={node} version={grants.data?.grants.length ?? 0} />
    </>
  );
}

function NewGrant(props: { context: Context; node: TreeNode; subjects: Subjects; onCreated: () => void }) {
  const { t } = useI18n();
  const { subjects, context } = props;
  const options = [
    ...subjects.roles.map((role) => ({ value: `role:${role.id}`, label: label(t, "role", role.name), group: t("grants.groupRoles") })),
    ...subjects.accounts.map((account) => ({ value: `account:${account.id}`, label: `${account.display_name} (${account.username})`, group: t("grants.groupPeople") })),
    ...subjects.accounts.map((account) => ({ value: `ai_of:${account.id}`, label: t("grants.aiOf", { name: account.display_name }), group: t("grants.groupAi") })),
  ];
  const [form, setForm] = useState({
    subject: options[0]?.value ?? "",
    capability: context.registry.capabilities[0]?.key ?? "",
    effect: "allow",
    expires: "",
    reason: "",
  });
  const { run, busy, error } = useAction();
  return (
    <section className="card">
      <h2>{t("grants.add")}</h2>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const [subject_type, subject_id] = form.subject.split(":");
          const body = {
            subject_type,
            subject_id,
            capability: form.capability,
            effect: form.effect,
            expires_at: form.expires ? new Date(form.expires).toISOString() : null,
            reason: form.reason || null,
          };
          if (await run(() => post(`/api/v1/nodes/${props.node.id}/grants`, body))) props.onCreated();
        }}
      >
        <div className="grid">
          <Field label={t("grants.who")}>
            <Select value={form.subject} onChange={(subject) => setForm({ ...form, subject })} options={options} />
          </Field>
          <Field label={t("grants.capability")}>
            <Select
              value={form.capability}
              onChange={(capability) => setForm({ ...form, capability })}
              options={context.registry.capabilities.map((capability) => ({
                value: capability.key,
                label: `${label(t, "capability", capability.key)} — ${label(t, "class", capability.class)}`,
              }))}
            />
          </Field>
          <Field label={t("grants.effect")}>
            <Select value={form.effect} onChange={(effect) => setForm({ ...form, effect })} options={EFFECTS.map((value) => ({ value, label: label(t, "effect", value) }))} />
          </Field>
          <Field label={t("grants.expires")} hint={t("grants.expiresHint")}>
            <input type="datetime-local" value={form.expires} onChange={(event) => setForm({ ...form, expires: event.target.value })} />
          </Field>
          <Field label={t("grants.reason")}>
            <TextInput value={form.reason} onChange={(reason) => setForm({ ...form, reason })} />
          </Field>
        </div>
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy}>
            {t("grants.add")}
          </Button>
        </div>
      </form>
    </section>
  );
}

function Effective({ context, node, version }: { context: Context; node: TreeNode; version: number }) {
  const { t } = useI18n();
  const [ai, setAi] = useState(false);
  const effective = useLoad(
    () => get<{ accounts: { id: string; username: string; display_name: string; effects: Record<string, string> }[] }>(`/api/v1/nodes/${node.id}/effective?ai=${ai}`),
    [node.id, ai, version, context.tree],
  );
  return (
    <section className="card">
      <h2>{t("effective.title")}</h2>
      <div className="choices">
        <Button kind={ai ? "plain" : "primary"} onClick={() => setAi(false)}>
          {t("simulate.person")}
        </Button>
        <Button kind={ai ? "primary" : "plain"} onClick={() => setAi(true)}>
          {t("simulate.ai")}
        </Button>
      </div>
      <Loading of={effective} />
      {effective.data && (
        <div className="scroll">
          <table className="matrix">
            <thead>
              <tr>
                <th>{t("grants.capability")}</th>
                {effective.data.accounts.map((account) => (
                  <th key={account.id}>
                    <Link to={`/node/${node.id}/simulate?account=${account.id}`}>{account.display_name}</Link>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {context.registry.capabilities.map((capability) => (
                <tr key={capability.key}>
                  <td>{label(t, "capability", capability.key)}</td>
                  {effective.data?.accounts.map((account) => (
                    <td key={account.id}>
                      <EffectBadge effect={account.effects[capability.key] ?? "deny"} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ── simulation ──────────────────────────────────────────────────────────

interface Resolution {
  effect: string;
  node_id: string | null;
  grants: string[];
}

interface Verdict extends Resolution {
  kind: "person" | "ai";
  halted_at?: string | null;
  ai_usable?: boolean;
  owner?: Resolution;
  policy?: { policy: string; node_id: string | null; effect: string };
  ai_grant?: Resolution | null;
}

interface Simulation {
  capabilities: { key: string; class: string; ai_usable: boolean; effect: string; capability: Verdict; view: Verdict | null }[];
  grants: Grant[];
  node_names: Record<string, string>;
}

function Simulate({ context, node }: { context: Context; node: TreeNode }) {
  const { t } = useI18n();
  const me = context.session.account.id;
  const asked = new URLSearchParams(window.location.search).get("account");
  const [account, setAccount] = useState(asked ?? me);
  const [ai, setAi] = useState(false);
  const subjects = useLoad(() => (node.can?.grant_manage ? get<Subjects>("/api/v1/subjects") : Promise.resolve(null)), [node.id]);
  const result = useLoad(() => get<Simulation>(`/api/v1/authz/simulate?account=${account}&node=${node.id}&ai=${ai}`), [account, node.id, ai, context.tree]);

  const grantsById = new Map((result.data?.grants ?? []).map((grant) => [grant.id, grant]));
  const nodeName = (id: string | null | undefined) => (id ? (result.data?.node_names[id] ?? t("tree.hidden")) : "");
  const fromGrants = (resolution: Resolution): string =>
    resolution.grants.length === 0
      ? t("why.noGrant")
      : t("why.grant", {
          effect: label(t, "effect", resolution.effect),
          who: resolution.grants.map((id) => (grantsById.has(id) ? subjectText(t, grantsById.get(id)!.subject) : "?")).join(", "),
          node: nodeName(resolution.node_id),
        });
  const explain = (row: Simulation["capabilities"][number]): string[] => {
    const lines: string[] = [];
    const verdict = row.capability;
    if (verdict.kind === "person") {
      lines.push(fromGrants(verdict));
    } else {
      if (verdict.halted_at) lines.push(t("why.halted", { node: nodeName(verdict.halted_at) }));
      if (verdict.ai_usable === false) lines.push(t("why.notForAi"));
      if (verdict.owner) lines.push(t("why.owner", { text: fromGrants(verdict.owner) }));
      if (verdict.policy) {
        const policy = { policy: label(t, "policy", verdict.policy.policy), node: nodeName(verdict.policy.node_id), effect: label(t, "effect", verdict.policy.effect) };
        lines.push(verdict.policy.node_id ? t("why.policy", policy) : t("why.noPolicy", policy));
      }
      lines.push(verdict.ai_grant ? t("why.aiGrant", { text: fromGrants(verdict.ai_grant) }) : t("why.noAiGrant"));
    }
    if (row.view && row.view.effect !== "allow") lines.push(t("why.viewNeeded"));
    return lines;
  };

  return (
    <section className="card">
      <h2>{t("simulate.title")}</h2>
      <p className="hint">{t("simulate.intro")}</p>
      <div className="row">
        {subjects.data && (
          <Select
            value={account}
            onChange={setAccount}
            options={subjects.data.accounts.filter((option) => option.status === "active").map((option) => ({ value: option.id, label: `${option.display_name} (${option.username})` }))}
          />
        )}
        <div className="choices">
          <Button kind={ai ? "plain" : "primary"} onClick={() => setAi(false)}>
            {t("simulate.person")}
          </Button>
          <Button kind={ai ? "primary" : "plain"} onClick={() => setAi(true)}>
            {t("simulate.ai")}
          </Button>
        </div>
      </div>
      <Loading of={result} />
      {result.data && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>{t("grants.capability")}</th>
                <th>{t("simulate.result")}</th>
                <th>{t("simulate.why")}</th>
              </tr>
            </thead>
            <tbody>
              {result.data.capabilities.map((row) => (
                <tr key={row.key}>
                  <td>
                    {label(t, "capability", row.key)}
                    <div className="hint">{row.key}</div>
                  </td>
                  <td>
                    <EffectBadge effect={row.effect} />
                  </td>
                  <td>
                    {explain(row).map((line, index) => (
                      <div key={index} className="why">
                        {line}
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ── history ─────────────────────────────────────────────────────────────

export function EventTable({ events, zone, showNode }: { events: EventRow[]; zone: string; showNode?: boolean }) {
  const { t } = useI18n();
  if (events.length === 0) return <p className="muted">{t("history.empty")}</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>{t("history.when")}</th>
            <th>{t("history.who")}</th>
            <th>{t("history.what")}</th>
            {showNode && <th>{t("history.where")}</th>}
            <th>{t("history.details")}</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.seq}>
              <td>
                <Time at={event.at} zone={zone} />
              </td>
              <td>
                {event.actor ?? <span className="muted">{t("history.system")}</span>}
                <div className="hint">{event.via}</div>
              </td>
              <td>{label(t, "event", event.type)}</td>
              {showNode && <td>{event.node_id ? (event.node_name ?? <span className="muted">{t("history.deletedNode")}</span>) : ""}</td>}
              <td className="payload">
                {Object.entries(event.payload)
                  .filter(([, value]) => value !== null && value !== "")
                  .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`)
                  .join(" · ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function History({ context, node }: { context: Context; node: TreeNode }) {
  const { t } = useI18n();
  const [subtree, setSubtree] = useState(true);
  const events = useLoad(() => get<{ events: EventRow[] }>(`/api/v1/events?node=${node.id}&subtree=${subtree}&limit=200`), [node.id, subtree, context.tree]);
  return (
    <section className="card">
      <h2>{t("history.title")}</h2>
      <label className="check">
        <input type="checkbox" checked={subtree} onChange={(event) => setSubtree(event.target.checked)} />
        {t("history.subtree")}
      </label>
      <Loading of={events} />
      {events.data && <EventTable events={events.data.events} zone={context.session.account.timezone} showNode={subtree} />}
    </section>
  );
}
