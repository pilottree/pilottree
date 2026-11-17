// A node's secrets: where each is kept, who gets it, and — for those
// allowed — what it is. PilotTree itself never holds a value.
import { useState } from "react";

import { del, get, post } from "../api";
import { useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Link, Loading, Select, TextInput, useAction, useLoad } from "../ui";
import type { Agent } from "./agent";

interface Secret {
  id: string;
  node_id: string;
  inherited: boolean;
  name: string;
  description: string;
  backend: string;
  locator: string | null;
  production: boolean;
  given_to_my_sessions: boolean;
  can_manage: boolean;
  can_view: boolean;
}

interface SecretList {
  secrets: Secret[];
  can_manage: boolean;
  backends: string[];
}

export function SecretsTab({ node, agents, nodeName }: { node: { id: string }; agents: Agent[]; nodeName: (id: string) => string }) {
  const { t } = useI18n();
  const list = useLoad(() => get<SecretList>(`/api/v1/nodes/${node.id}/secrets`), [node.id]);
  const [adding, setAdding] = useState(false);
  const [revealing, setRevealing] = useState<Secret | null>(null);
  if (!list.data) return <Loading of={list} />;
  const { secrets, can_manage: canManage, backends } = list.data;
  // The machines that say they can read secrets at all.
  const readers = agents.filter((agent) => agent.status === "online" && (agent.limits.sessions?.secret_backends?.length ?? 0) > 0);
  return (
    <section className="card">
      <div className="actions spread">
        <h2>{t("secret.title")}</h2>
        {canManage && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {t("secret.add")}
          </Button>
        )}
      </div>
      <p className="hint">{t("secret.intro")}</p>
      {secrets.length === 0 ? (
        <p className="muted">{t("secret.none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("secret.name")}</th>
              <th>{t("secret.where")}</th>
              <th>{t("secret.definedOn")}</th>
              <th>{t("secret.sessions")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {secrets.map((secret) => (
              <tr key={secret.id}>
                <td>
                  <code>{secret.name}</code>
                  {secret.description && <div className="hint">{secret.description}</div>}
                </td>
                <td>
                  {secret.backend}
                  {secret.locator && (
                    <>
                      {" "}
                      <code>{secret.locator}</code>
                    </>
                  )}
                </td>
                <td>{secret.inherited ? <Link to={`/node/${secret.node_id}/secrets`}>{nodeName(secret.node_id)}</Link> : t("secret.here")}</td>
                <td>
                  {secret.production ? (
                    <span className="badge production">{t("secret.production")}</span>
                  ) : secret.given_to_my_sessions ? (
                    t("secret.given")
                  ) : (
                    <span className="muted">{t("secret.notGiven")}</span>
                  )}
                </td>
                <td>
                  <div className="actions wrap">
                    {secret.can_view && <Button onClick={() => setRevealing(secret)}>{t("secret.reveal")}</Button>}
                    {secret.can_manage && (
                      <ConfirmButton
                        kind="danger"
                        title={t("secret.remove")}
                        message={t("secret.removeAsk", { name: secret.name })}
                        confirmLabel={t("common.remove")}
                        action={() => del(`/api/v1/secrets/${secret.id}`).then(list.reload)}
                      >
                        {t("common.remove")}
                      </ConfirmButton>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {adding && <AddSecret node={node} backends={backends} onClose={() => setAdding(false)} onAdded={list.reload} />}
      {revealing && <Reveal secret={revealing} readers={readers} onClose={() => setRevealing(null)} />}
    </section>
  );
}

function AddSecret(props: { node: { id: string }; backends: string[]; onClose: () => void; onAdded: () => void }) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [backend, setBackend] = useState(props.backends[0] ?? "");
  const [locator, setLocator] = useState("");
  const [description, setDescription] = useState("");
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("secret.add")} onClose={props.onClose}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const body = { name: name.trim(), backend, locator: locator.trim(), description };
          if (await run(() => post(`/api/v1/nodes/${props.node.id}/secrets`, body))) {
            props.onAdded();
            props.onClose();
          }
        }}
      >
        <p>{t("secret.addIntro")}</p>
        <Field label={t("secret.name")} hint={t("secret.nameHint")}>
          <TextInput value={name} onChange={setName} required autoFocus />
        </Field>
        <Field label={t("secret.backend")}>
          <Select value={backend} onChange={setBackend} options={props.backends.map((key) => ({ value: key, label: key }))} />
        </Field>
        <Field label={t("secret.locator")} hint={t("secret.locatorHint")}>
          <TextInput value={locator} onChange={setLocator} required />
        </Field>
        <Field label={t("secret.description")}>
          <TextInput value={description} onChange={setDescription} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={props.onClose}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("common.add")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Has a machine read the secret and shows what it is, once. */
function Reveal({ secret, readers, onClose }: { secret: Secret; readers: Agent[]; onClose: () => void }) {
  const { t } = useI18n();
  const [agent, setAgent] = useState(readers[0]?.id ?? "");
  const [value, setValue] = useState<string | null>(null);
  const { run, busy, error } = useAction();
  return (
    <Dialog title={t("secret.revealTitle", { name: secret.name })} onClose={onClose}>
      {readers.length === 0 ? (
        <p>{t("secret.noReader")}</p>
      ) : value === null ? (
        <>
          <p>{t("secret.revealIntro")}</p>
          <Field label={t("secret.readBy")}>
            <Select value={agent} onChange={setAgent} options={readers.map((reader) => ({ value: reader.id, label: reader.name }))} />
          </Field>
        </>
      ) : (
        <>
          <Copyable text={value} />
          <p className="hint">{t("secret.revealedHint")}</p>
        </>
      )}
      <ErrorText error={error} />
      <div className="actions">
        <Button onClick={onClose}>{t("common.close")}</Button>
        {readers.length > 0 && value === null && (
          <Button
            kind="primary"
            disabled={busy || !agent}
            onClick={() =>
              run(async () => {
                const shown = await post<{ value: string }>(`/api/v1/secrets/${secret.id}/reveal`, { agent_id: agent });
                setValue(shown.value);
              })
            }
          >
            {t("secret.reveal")}
          </Button>
        )}
      </div>
    </Dialog>
  );
}
