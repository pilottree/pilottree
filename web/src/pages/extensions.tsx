// Extension modules: programs someone else wrote, run on machines for
// what PilotTree does not know by itself. Installing one and switching it
// on for a machine (administration), and asking for one of its operations
// on a node.
import { useState } from "react";

import { del, get, post, put } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, ErrorText, Field, Link, Loading, Select, TextInput, Time, useAction, useLoad, usePoll } from "../ui";
import type { Operation } from "./operations";

export interface Param {
  key: string;
  label: string;
  kind: string;
  required: boolean;
  default: unknown;
  choices: string[];
}

export interface ModuleOperation {
  key: string;
  capability: string;
  name: string;
  description: string;
  class: string;
  ai: boolean;
  risk: string[];
  reversible: boolean;
  node_types: string[];
  timeout_seconds: number;
  params: Param[];
}

interface OnMachine {
  agent: string;
  name: string;
  production: boolean;
  runs_modules: boolean;
  placed_by_hand: boolean;
  trusts_signer: boolean;
  isolates: boolean;
  enabled: boolean;
  state: string | null;
  version: string | null;
  code: string | null;
  error: string | null;
  isolated: boolean | null;
}

interface Module {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  license: string;
  command: string[];
  resources: { network: string[]; paths: string[]; devices: string[]; programs: string[] };
  node_types: { key: string }[];
  edge_types: { key: string }[];
  event_types: { key: string }[];
  discovers: boolean;
  operations: ModuleOperation[];
  size?: number;
  sha256?: string;
  signer?: string;
  installed_by?: string;
  installed_at?: string;
  files?: { name: string; size: number }[];
  machines?: OnMachine[];
}

interface Read {
  extension: Module | null;
  files?: { name: string; size: number }[];
  size?: number;
  sha256?: string;
  signature?: "valid" | "invalid" | "none";
  signer?: string;
  problems: string[];
  installed?: string | null;
  machines?: OnMachine[];
}

/** A key, short enough to compare by eye with what a machine's configuration lists. */
function shortKey(key: string): string {
  return key.length > 16 ? `${key.slice(0, 8)}…${key.slice(-6)}` : key;
}

async function base64Of(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text = "";
  for (let at = 0; at < bytes.length; at += 0x8000) text += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  return btoa(text);
}

/** Everything a module says of itself, for whoever is about to install it. */
function Contents({ module, files }: { module: Module; files?: { name: string; size: number }[] }) {
  const { t } = useI18n();
  const asks = (["network", "paths", "devices", "programs"] as const).filter((what) => module.resources[what].length > 0);
  return (
    <div data-testid="extension-contents">
      <p>
        <strong>{module.name}</strong> {module.version} <span className="hint">{[module.id, module.author, module.license].filter(Boolean).join(" · ")}</span>
      </p>
      {module.description && <p>{module.description}</p>}
      <h3>{t("ext.runs")}</h3>
      <p>
        <code>{module.command.join(" ")}</code>
      </p>
      <h3>{t("ext.asksFor")}</h3>
      {asks.length === 0 ? (
        <p className="muted">{t("ext.asksNothing")}</p>
      ) : (
        <ul>
          {asks.map((what) => (
            <li key={what}>
              {t(`ext.resource.${what}`)}: {module.resources[what].join(", ")}
            </li>
          ))}
        </ul>
      )}
      <p className="hint">{t("ext.asksHint")}</p>
      <h3>{t("ext.adds")}</h3>
      <ul>
        {module.node_types.length > 0 && (
          <li>
            {t("pack.nodeTypes")}: {module.node_types.map((kind) => kind.key).join(", ")}
          </li>
        )}
        {module.edge_types.length > 0 && (
          <li>
            {t("pack.edgeTypes")}: {module.edge_types.map((kind) => kind.key).join(", ")}
          </li>
        )}
        {module.discovers && <li>{t("ext.discovers")}</li>}
      </ul>
      {module.operations.length > 0 && (
        <table className="compact" data-testid="extension-operations">
          <thead>
            <tr>
              <th>{t("ext.operation")}</th>
              <th>{t("ext.capability")}</th>
              <th>{t("ext.does")}</th>
              <th>{t("ext.forAi")}</th>
            </tr>
          </thead>
          <tbody>
            {module.operations.map((operation) => (
              <tr key={operation.key}>
                <td>
                  {operation.name}
                  {operation.description && <div className="hint">{operation.description}</div>}
                </td>
                <td>
                  <code>{operation.capability}</code>
                </td>
                <td>
                  {t(`ext.class.${operation.class}`)}
                  {operation.class !== "read" && !operation.reversible && <span className="badge risk">{t("ext.irreversible")}</span>}
                  {operation.risk.map((tag) => (
                    <span key={tag} className="badge risk">
                      {tag}
                    </span>
                  ))}
                </td>
                <td>{operation.ai ? t("common.yes") : t("common.no")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {files && (
        <details>
          <summary>{t("ext.files", { count: files.length })}</summary>
          <ul className="plain">
            {files.map((file) => (
              <li key={file.name}>
                <code>{file.name}</code> <span className="muted">{t("op.bytes", { count: file.size })}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

/** What each machine that could run it says, or would say. */
function Machines({ module, machines, onChanged }: { module: string | null; machines: OnMachine[]; onChanged: () => void }) {
  const { t } = useI18n();
  const { run, busy, error } = useAction();
  if (machines.length === 0) return <p className="muted">{t("ext.noMachines")}</p>;
  return (
    <>
      <ErrorText error={error} />
      <table className="compact" data-testid="extension-machines">
        <tbody>
          {machines.map((machine) => (
            <tr key={machine.agent}>
              <td>
                {machine.name} {machine.production && <span className="badge production">{t("tree.production")}</span>}
              </td>
              <td>
                {!machine.runs_modules ? (
                  <span className="muted">{t("ext.machine.runsNone")}</span>
                ) : machine.placed_by_hand ? (
                  t("ext.machine.byHand")
                ) : machine.trusts_signer ? (
                  t("ext.machine.trusts")
                ) : (
                  <span className="warning">{t("ext.machine.trustsNot")}</span>
                )}
                {machine.runs_modules && <div className="hint">{machine.isolates ? t("ext.machine.isolates") : t("ext.machine.isolatesNot")}</div>}
              </td>
              <td>
                {machine.enabled && (
                  <>
                    <span className={`badge ext-${machine.state}`} data-testid="extension-state">
                      {label(t, "ext.state", machine.state ?? "waiting")}
                    </span>{" "}
                    {machine.state === "ready" && machine.version}
                    {machine.error && <div className="hint">{machine.error}</div>}
                  </>
                )}
              </td>
              <td>
                {module &&
                  (machine.enabled ? (
                    <Button disabled={busy} onClick={() => run(() => del(`/api/v1/admin/extensions/${module}/machines/${machine.agent}`).then(onChanged))}>
                      {t("ext.switchOff")}
                    </Button>
                  ) : (
                    <Button disabled={busy} onClick={() => run(() => put(`/api/v1/admin/extensions/${module}/machines/${machine.agent}`, {}).then(onChanged))}>
                      {t("ext.switchOn")}
                    </Button>
                  ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

interface Listed {
  id: string;
  version: string;
  name: string;
  description: string;
  size: number;
  signer: string;
  publisher: string;
  listed_as: string;
  installed: string | null;
}

/** What a package is, once read, and the button that installs it. */
function ReadPackage({ read, busy, onInstall }: { read: Read; busy: boolean; onInstall: () => void }) {
  const { t } = useI18n();
  return (
    <>
      {read.problems.length > 0 && (
        <ul className="error" data-testid="extension-problems">
          {read.problems.map((problem) => (
            <li key={problem}>{problem}</li>
          ))}
        </ul>
      )}
      {read.extension && (
        <>
          <p data-testid="extension-signed" className={read.signature === "valid" ? "" : "warning"}>
            {read.signature === "valid" ? t("ext.signedBy", { key: shortKey(read.signer ?? "") }) : read.signature === "invalid" ? t("ext.signatureInvalid") : t("ext.unsignedWarning")}
          </p>
          <Contents module={read.extension} files={read.files} />
          <h3>{t("ext.machines")}</h3>
          <Machines module={null} machines={read.machines ?? []} onChanged={() => {}} />
        </>
      )}
      {read.extension && read.problems.length === 0 && (
        <div className="actions">
          {read.installed && <span className="hint">{t("pack.replaces", { version: read.installed })}</span>}
          <Button kind="primary" disabled={busy} onClick={onInstall}>
            {t("ext.installIt")}
          </Button>
        </div>
      )}
    </>
  );
}

/** The modules an index lists: fetched by the server, read like any other before they are installed. */
function FromIndex({ onInstalled }: { onInstalled: () => void }) {
  const { t } = useI18n();
  const index = useLoad(() => get<{ address: string; name?: string; packages: Listed[]; error?: string }>("/api/v1/admin/extension-index"), []);
  const [read, setRead] = useState<{ of: Listed; read: Read } | null>(null);
  const { run, busy, error } = useAction();
  if (!index.data) return <Loading of={index} />;
  if (!index.data.address) return null;
  const same = (entry: Listed) => read?.of.id === entry.id && read.of.version === entry.version;
  return (
    <section className="card" data-testid="extension-index">
      <h2>{t("ext.index.title")}</h2>
      <p className="hint">
        {index.data.name ? `${index.data.name} · ` : ""}
        <code>{index.data.address}</code> · {t("ext.index.hint")}
      </p>
      {index.data.error && <p className="error">{index.data.error}</p>}
      <ErrorText error={error} />
      {index.data.packages.length === 0 && !index.data.error && <p className="muted">{t("ext.index.empty")}</p>}
      <table>
        <tbody>
          {index.data.packages.map((entry) => (
            <tr key={`${entry.id} ${entry.version}`}>
              <td>
                <strong>{entry.name || entry.id}</strong> {entry.version} {entry.listed_as && <span className="badge">{label(t, "ext.listed", entry.listed_as)}</span>}
                <div className="hint">{entry.description}</div>
                <div className="hint">
                  {entry.publisher} {entry.signer ? `· ${t("ext.signedBy", { key: shortKey(entry.signer) })}` : `· ${t("ext.unsigned")}`}
                </div>
              </td>
              <td className="hint">{entry.installed ? t("ext.index.installed", { version: entry.installed }) : ""}</td>
              <td>
                <Button disabled={busy} onClick={() => run(async () => setRead({ of: entry, read: await post<Read>("/api/v1/admin/extension-index/inspect", { id: entry.id, version: entry.version }) }))}>
                  {t("pack.read")}
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {read && index.data.packages.some(same) && (
        <ReadPackage
          read={read.read}
          busy={busy}
          onInstall={() =>
            run(async () => {
              await post("/api/v1/admin/extension-index/install", { id: read.of.id, version: read.of.version });
              setRead(null);
              index.reload();
              onInstalled();
            })
          }
        />
      )}
    </section>
  );
}

export function ExtensionsAdmin() {
  const { t } = useI18n();
  const list = usePoll(() => get<{ extensions: Module[] }>("/api/v1/extensions"), [], 5000);
  const [file, setFile] = useState<File | null>(null);
  const [signed, setSigned] = useState<{ signer: string; signature: string }>({ signer: "", signature: "" });
  const [read, setRead] = useState<Read | null>(null);
  const { run, busy, error } = useAction();
  if (!list.data) return <Loading of={list} />;
  const body = async () => ({ package: await base64Of(file!), ...signed });
  return (
    <>
      <section className="card">
        <h2>{t("ext.title")}</h2>
        <p className="hint">{t("ext.intro")}</p>
        {list.data.extensions.length === 0 && <p className="muted">{t("ext.none")}</p>}
      </section>
      {list.data.extensions.map((module) => (
        <section className="card" key={module.id} data-testid="extension">
          <div className="actions spread wrap">
            <h2>
              {module.name} <span className="muted">{module.version}</span>
            </h2>
            <ConfirmButton title={t("ext.remove")} message={t("ext.removeConfirm", { name: module.name })} confirmLabel={t("ext.remove")} kind="danger" action={() => del(`/api/v1/admin/extensions/${module.id}`).then(list.reload)}>
              {t("ext.remove")}
            </ConfirmButton>
          </div>
          <p className="hint">
            {module.signer ? t("ext.signedBy", { key: shortKey(module.signer) }) : t("ext.unsigned")} · {module.installed_by} · <Time at={module.installed_at ?? null} />
          </p>
          <details>
            <summary>{t("ext.whatItIs")}</summary>
            <Contents module={module} files={module.files} />
          </details>
          <h3>{t("ext.machines")}</h3>
          <p className="hint">{t("ext.machinesHint")}</p>
          <Machines module={module.id} machines={module.machines ?? []} onChanged={list.reload} />
        </section>
      ))}
      <section className="card">
        <h2>{t("ext.install")}</h2>
        <Field label={t("ext.package")} hint={t("ext.packageHint")}>
          <input
            type="file"
            accept=".gz,.tgz,application/gzip"
            data-testid="extension-package"
            onChange={(event) => {
              setFile(event.target.files?.[0] ?? null);
              setRead(null);
            }}
          />
        </Field>
        <Field label={t("ext.signature")} hint={t("ext.signatureHint")}>
          <input
            type="file"
            accept=".sig,application/json,text/plain"
            data-testid="extension-signature"
            onChange={async (event) => {
              const chosen = event.target.files?.[0];
              let said = { signer: "", signature: "" };
              try {
                const parsed = chosen ? JSON.parse(await chosen.text()) : {};
                said = { signer: String(parsed.signer ?? ""), signature: String(parsed.signature ?? "") };
              } catch {
                // Not a signature file: as if there were none, and the server says so.
              }
              setSigned(said);
              setRead(null);
            }}
          />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button disabled={busy || !file} onClick={() => run(async () => setRead(await post<Read>("/api/v1/admin/extensions/inspect", await body())))}>
            {t("pack.read")}
          </Button>
        </div>
        {read && (
          <ReadPackage
            read={read}
            busy={busy}
            onInstall={() =>
              run(async () => {
                await post("/api/v1/admin/extensions", await body());
                setRead(null);
                setFile(null);
                list.reload();
              })
            }
          />
        )}
      </section>
      <FromIndex onInstalled={list.reload} />
    </>
  );
}

/** What an operation is told, from what was typed: left empty is left out. */
export function paramsOf(operation: { params: Param[] }, values: Record<string, string>): Record<string, unknown> {
  const told: Record<string, unknown> = {};
  for (const param of operation.params) {
    const value = values[param.key];
    if (value === undefined || value === "") continue;
    told[param.key] = param.kind === "number" ? Number(value) : param.kind === "boolean" ? value === "true" : value;
  }
  return told;
}

/** A field for each thing an operation is told, made from what it declares. */
export function ParamFields({ params, values, onChange }: { params: Param[]; values: Record<string, string>; onChange: (values: Record<string, string>) => void }) {
  const { t } = useI18n();
  return (
    <>
      {params.map((param) => (
        <Field key={param.key} label={param.label || param.key} hint={param.default !== null && param.default !== undefined ? t("ext.defaultIs", { value: String(param.default) }) : undefined}>
          {param.kind === "choice" || param.kind === "boolean" ? (
            <Select
              value={values[param.key] ?? ""}
              onChange={(value) => onChange({ ...values, [param.key]: value })}
              options={[...(param.required ? [] : [{ value: "", label: "—" }]), ...(param.kind === "boolean" ? ["true", "false"] : param.choices).map((value) => ({ value, label: param.kind === "boolean" ? t(value === "true" ? "common.yes" : "common.no") : value }))]}
            />
          ) : (
            <TextInput value={values[param.key] ?? ""} onChange={(value) => onChange({ ...values, [param.key]: value })} required={param.required} />
          )}
        </Field>
      ))}
    </>
  );
}

interface Offer extends ModuleOperation {
  extension: string;
  extension_name: string;
  version: string;
  machine_state: string | null;
  machine_error: string;
  can: "allow" | "approval" | "deny";
}

/** What modules can be asked to do to a node, and asking. */
export function ModuleOperations({ node, onAsked }: { node: { id: string }; onAsked: () => void }) {
  const { t } = useI18n();
  const offered = useLoad(() => get<{ operations: Offer[] }>(`/api/v1/nodes/${node.id}/extension-operations`), [node.id]);
  const [chosen, setChosen] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [purpose, setPurpose] = useState("");
  const [asked, setAsked] = useState<Operation | null>(null);
  const { run, busy, error } = useAction();
  const operations = (offered.data?.operations ?? []).filter((operation) => operation.can !== "deny");
  const operation = operations.find((candidate) => candidate.capability === chosen) ?? operations[0];
  if (!operation) return null;
  const ready = operation.machine_state === "ready";
  return (
    <section className="card" data-testid="module-operations">
      <h2>{t("ext.onNode")}</h2>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          await run(async () => {
            const made = await post<{ operation: Operation }>(`/api/v1/nodes/${node.id}/operations`, { kind: "extension", operation: operation.capability, params: paramsOf(operation, values), purpose });
            setAsked(made.operation);
            onAsked();
          });
        }}
      >
        <Field label={t("ext.operation")} hint={operation.description || undefined}>
          <Select
            value={operation.capability}
            onChange={(value) => {
              setChosen(value);
              setValues({});
              setAsked(null);
            }}
            options={operations.map((candidate) => ({ value: candidate.capability, label: `${candidate.name} — ${candidate.extension_name}` }))}
          />
        </Field>
        <ParamFields params={operation.params} values={values} onChange={setValues} />
        <Field label={t("op.purpose")} hint={operation.can === "approval" ? t("op.purposeWaits") : undefined}>
          <TextInput value={purpose} onChange={setPurpose} />
        </Field>
        {!ready && <p className="warning">{operation.machine_state === null ? t("ext.notOnMachine") : t("ext.notReady", { state: label(t, "ext.state", operation.machine_state), error: operation.machine_error })}</p>}
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy}>
            {operation.can === "approval" ? t("op.askApproval") : t("op.run")}
          </Button>
          {asked && (
            <Link to={`/operation/${asked.id}`}>
              {label(t, "op.state", asked.state)}
              {asked.reason ? `: ${asked.reason}` : ""}
            </Link>
          )}
        </div>
      </form>
    </section>
  );
}
