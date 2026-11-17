// The platform administrator's view of what runs around the server: every
// agent and the roll-out of a newer one, and the backups.
import { del, get, post } from "../api";
import { useI18n } from "../i18n";
import { Button, ConfirmButton, ErrorText, Link, Loading, Time, useAction, useLoad, usePoll } from "../ui";
import { type Agent, AgentStatus, bytes } from "./agent";

interface Fleet {
  agents: Agent[];
  programs: { target: string; version: string; size: number; sha256: string }[];
}

export function Agents() {
  const { t } = useI18n();
  const fleet = usePoll(() => get<Fleet>("/api/v1/admin/agents"), [], 5000);
  const act = useAction();
  if (!fleet.data) return <Loading of={fleet} />;
  const { agents, programs } = fleet.data;
  const outdated = agents.filter((agent) => agent.latest_version && agent.status !== "revoked");
  const waiting = agents.some((agent) => agent.update.state === "queued" || agent.update.state === "waiting_approval");
  const start = (only?: string) =>
    act.run(async () => {
      await post("/api/v1/admin/agents/update", only ? { agents: [only] } : {});
      fleet.reload();
    });
  return (
    <>
      <section className="card">
        <h2>{t("fleet.programs")}</h2>
        {programs.length === 0 ? (
          <p className="muted">{t("fleet.noPrograms")}</p>
        ) : (
          <ul className="plain">
            {programs.map((program) => (
              <li key={program.target}>
                <strong>{program.version}</strong> · {program.target} · {bytes(program.size)} <code className="muted">{program.sha256.slice(0, 16)}…</code>
              </li>
            ))}
          </ul>
        )}
        <p className="hint">{t("fleet.rolloutHint")}</p>
        <ErrorText error={act.error} />
        <div className="actions">
          {waiting && (
            <Button
              disabled={act.busy}
              onClick={() =>
                act.run(async () => {
                  await post("/api/v1/admin/agents/update/cancel");
                  fleet.reload();
                })
              }
            >
              {t("fleet.cancel")}
            </Button>
          )}
          <ConfirmButton
            title={t("fleet.updateAll")}
            message={t("fleet.updateAllAsk", { count: outdated.length })}
            confirmLabel={t("fleet.updateAll")}
            disabled={outdated.length === 0}
            action={() => start()}
          >
            {t("fleet.updateAll")}
          </ConfirmButton>
        </div>
      </section>
      <section className="card">
        <h2>{t("fleet.agents")}</h2>
        {agents.length === 0 ? (
          <p className="muted">{t("fleet.noAgents")}</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("agent.name")}</th>
                <th>{t("agent.state")}</th>
                <th>{t("agent.version")}</th>
                <th>{t("fleet.update")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {agents.map((agent) => (
                <tr key={agent.id}>
                  <td>
                    <Link to={`/node/${agent.node_id}/machine`}>{agent.name}</Link>
                    <span className="muted"> {agent.host.hostname}</span>
                  </td>
                  <td>
                    <AgentStatus status={agent.status} />
                    {agent.status === "offline" && (
                      <span className="muted">
                        {" "}
                        <Time at={agent.last_seen_at} />
                      </span>
                    )}
                  </td>
                  <td>
                    {agent.version ?? "—"} <span className="muted">{agent.target}</span>
                  </td>
                  <td>
                    {agent.update.state !== "idle" ? (
                      <>
                        <span className={`badge update-${agent.update.state}`}>{t(`fleet.state.${agent.update.state}`)}</span>{" "}
                        {agent.update.version && <span className="muted">→ {agent.update.version}</span>}
                      </>
                    ) : agent.latest_version ? (
                      <span className="muted">{t("agent.newer", { version: agent.latest_version })}</span>
                    ) : (
                      <span className="muted">{agent.version ? t("fleet.upToDate") : "—"}</span>
                    )}
                    {agent.update.detail && <div className="muted">{agent.update.detail}</div>}
                    {agent.latest_version && agent.limits.updates !== "auto" && <div className="muted">{t("fleet.updatesOff")}</div>}
                  </td>
                  <td>
                    {agent.latest_version && agent.limits.updates === "auto" && ["idle", "failed", "waiting_approval"].includes(agent.update.state) && (
                      <ConfirmButton
                        title={t("fleet.updateOne")}
                        message={t("fleet.updateOneAsk", { name: agent.name, version: agent.latest_version })}
                        confirmLabel={t("fleet.updateOne")}
                        action={() => start(agent.id)}
                      >
                        {agent.update.state === "waiting_approval" ? t("fleet.approve") : t("fleet.updateOne")}
                      </ConfirmButton>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

interface BackupList {
  encrypted_with: "passphrase" | "recipients" | null;
  directory: string;
  /** A second place every backup is copied to, where one is configured. */
  bucket: { location: string; error: string | null } | null;
  backups: { name: string; kind: string; size: number; created_at: string; in_directory: boolean; in_bucket: boolean | null }[];
}

export function Backups() {
  const { t } = useI18n();
  const list = useLoad(() => get<BackupList>("/api/v1/admin/backups"), []);
  const make = useAction();
  if (!list.data) return <Loading of={list} />;
  const { encrypted_with: lock, directory, backups, bucket } = list.data;
  return (
    <>
      <section className="card">
        <h2>{t("backup.title")}</h2>
        {lock === null ? <p className="error">{t("backup.notConfigured")}</p> : <p>{t(`backup.lock.${lock}`)}</p>}
        <p className="hint">{t("backup.where", { directory })}</p>
        {bucket && (bucket.error ? <p className="error">{t("backup.bucketError", { location: bucket.location, reason: bucket.error })}</p> : <p className="hint">{t("backup.bucket", { location: bucket.location })}</p>)}
        <p className="hint">{t("backup.restoreHint")}</p>
        <ErrorText error={make.error} />
        <div className="actions">
          <Link to="/admin/settings">{t("backup.schedule")}</Link>
          <Button
            kind="primary"
            disabled={make.busy || lock === null}
            onClick={() =>
              make.run(async () => {
                await post("/api/v1/admin/backups");
                list.reload();
              })
            }
          >
            {make.busy ? t("backup.making") : t("backup.now")}
          </Button>
        </div>
      </section>
      <section className="card">
        {backups.length === 0 ? (
          <p className="muted">{t("backup.none")}</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("backup.made")}</th>
                <th>{t("backup.kind")}</th>
                <th>{t("backup.size")}</th>
                <th>{t("backup.file")}</th>
                {bucket && <th>{t("backup.places")}</th>}
                <th />
              </tr>
            </thead>
            <tbody>
              {backups.map((backup) => (
                <tr key={backup.name}>
                  <td>
                    <Time at={backup.created_at} />
                  </td>
                  <td>{t(`backup.kind.${backup.kind}`)}</td>
                  <td>{bytes(backup.size)}</td>
                  <td>
                    <code>{backup.name}</code>
                  </td>
                  {bucket && (
                    <td>
                      {[backup.in_directory && t("backup.inDirectory"), backup.in_bucket && t("backup.inBucket")].filter(Boolean).join(" + ")}
                      {backup.in_bucket === false && <span className="badge session-failed">{t("backup.notInBucket")}</span>}
                    </td>
                  )}
                  <td>
                    <ConfirmButton
                      title={t("backup.delete")}
                      message={t("backup.deleteAsk", { name: backup.name })}
                      confirmLabel={t("common.remove")}
                      kind="danger"
                      action={async () => {
                        await del(`/api/v1/admin/backups/${encodeURIComponent(backup.name)}`);
                        list.reload();
                      }}
                    >
                      {t("common.remove")}
                    </ConfirmButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
