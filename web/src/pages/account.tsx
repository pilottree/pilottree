// One's own account: profile, sign-in, devices, API tokens, notifications.
import { useState } from "react";

import { type EventRow, type Registry, del, get, patch, post } from "../api";
import type { Session } from "../app";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, Copyable, Dialog, ErrorText, Field, Loading, Tabs, TextInput, Time, useAction, useLoad } from "../ui";
import { passkeysSupported } from "../webauthn";
import { PasskeySetup, RecoveryCodes, TotpSetup } from "./entry";

export function AccountPage({ session, path }: { session: Session; path: string }) {
  const { t } = useI18n();
  const tab = path.split("/")[2] ?? "profile";
  const tabs = ["profile", "security", "devices", "tokens", "notifications"].map((id) => ({
    id,
    label: t(`account.tab.${id}`),
    to: id === "profile" ? "/account" : `/account/${id}`,
  }));
  return (
    <>
      <h1>{t("account.title")}</h1>
      <Tabs tabs={tabs} current={tab} />
      {tab === "profile" && <Profile session={session} />}
      {tab === "security" && <Security />}
      {tab === "devices" && <Devices session={session} />}
      {tab === "tokens" && <Tokens session={session} />}
      {tab === "notifications" && <Notifications session={session} />}
    </>
  );
}

function Profile({ session }: { session: Session }) {
  const { t } = useI18n();
  const me = useLoad(() => get<{ display_name: string; email: string | null; timezone: string; username: string; roles: string[] }>("/api/v1/me"), []);
  const [draft, setDraft] = useState<{ display_name?: string; email?: string; timezone?: string }>({});
  const save = useAction();
  const [saved, setSaved] = useState(false);
  if (!me.data) return <Loading of={me} />;
  return (
    <section className="card">
      <p>
        {t("entry.username")}: <strong>{me.data.username}</strong> · {me.data.roles.map((role) => label(t, "role", role)).join(", ") || t("account.noRoles")}
      </p>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          setSaved(false);
          if (await save.run(() => patch("/api/v1/me", draft))) {
            setSaved(true);
            setDraft({});
            me.reload();
            session.refresh();
          }
        }}
      >
        <Field label={t("entry.displayName")}>
          <TextInput value={draft.display_name ?? me.data.display_name} onChange={(display_name) => setDraft({ ...draft, display_name })} required />
        </Field>
        <Field label={t("account.email")} hint={t("account.emailHint")}>
          <TextInput type="email" value={draft.email ?? me.data.email ?? ""} onChange={(email) => setDraft({ ...draft, email })} />
        </Field>
        <Field label={t("account.timezone")} hint={t("account.timezoneHint", { zone: Intl.DateTimeFormat().resolvedOptions().timeZone })}>
          <TextInput value={draft.timezone ?? me.data.timezone} onChange={(timezone) => setDraft({ ...draft, timezone })} required />
        </Field>
        <ErrorText error={save.error} />
        <div className="actions">
          {saved && <span className="muted">{t("common.saved")}</span>}
          <Button type="submit" kind="primary" disabled={save.busy || Object.keys(draft).length === 0}>
            {t("common.save")}
          </Button>
        </div>
      </form>
    </section>
  );
}

function Security() {
  const { t } = useI18n();
  const me = useLoad(() => get<{ recovery_codes_left: number; has_totp: boolean; passkeys: number }>("/api/v1/me"), []);
  const [passwords, setPasswords] = useState({ current: "", new: "" });
  const change = useAction();
  const [changed, setChanged] = useState<number | null>(null);
  const [replacing, setReplacing] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  const regenerate = useAction();
  return (
    <>
      <section className="card">
        <h2>{t("security.password")}</h2>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            await change.run(async () => {
              const result = await post<{ other_sessions_ended: number }>("/api/v1/me/password", passwords);
              setChanged(result.other_sessions_ended);
              setPasswords({ current: "", new: "" });
            });
          }}
        >
          <Field label={t("security.current")}>
            <TextInput type="password" value={passwords.current} onChange={(current) => setPasswords({ ...passwords, current })} autoComplete="current-password" required />
          </Field>
          <Field label={t("security.new")} hint={t("entry.passwordHint")}>
            <TextInput type="password" value={passwords.new} onChange={(next) => setPasswords({ ...passwords, new: next })} autoComplete="new-password" required />
          </Field>
          <ErrorText error={change.error} />
          {changed !== null && <p className="ok">{t("security.changed", { count: changed })}</p>}
          <div className="actions">
            <Button type="submit" kind="primary" disabled={change.busy}>
              {t("security.change")}
            </Button>
          </div>
        </form>
      </section>
      <section className="card">
        <h2>{t("security.app")}</h2>
        <p className="hint">{t("security.appHint")}</p>
        <div className="actions">
          {me.data?.has_totp && (me.data?.passkeys ?? 0) > 0 && (
            <ConfirmButton
              title={t("security.removeApp")}
              message={t("security.removeAppAsk")}
              confirmLabel={t("common.remove")}
              kind="danger"
              action={async () => {
                await del("/api/v1/me/totp");
                me.reload();
              }}
            >
              {t("security.removeApp")}
            </ConfirmButton>
          )}
          <Button onClick={() => setReplacing(true)}>{me.data?.has_totp === false ? t("security.setUpApp") : t("security.replaceApp")}</Button>
        </div>
        {replacing && (
          <Dialog title={t("security.replaceApp")} onClose={() => setReplacing(false)}>
            <TotpSetup
              onConfirmed={() => {
                setReplacing(false);
                me.reload();
              }}
            />
          </Dialog>
        )}
      </section>
      <Passkeys onChanged={me.reload} />
      <section className="card">
        <h2>{t("security.recovery")}</h2>
        <p>{t("security.recoveryLeft", { count: me.data?.recovery_codes_left ?? 0 })}</p>
        <ErrorText error={regenerate.error} />
        <div className="actions">
          <ConfirmButton
            title={t("security.newCodes")}
            message={t("security.newCodesAsk")}
            confirmLabel={t("security.newCodes")}
            action={async () => setCodes((await post<{ recovery_codes: string[] }>("/api/v1/me/recovery-codes")).recovery_codes)}
          >
            {t("security.newCodes")}
          </ConfirmButton>
        </div>
        {codes && (
          <Dialog title={t("enroll.recoveryTitle")} onClose={() => setCodes(null)}>
            <RecoveryCodes
              codes={codes}
              onSaved={() => {
                setCodes(null);
                me.reload();
              }}
            />
          </Dialog>
        )}
      </section>
    </>
  );
}

function Passkeys({ onChanged }: { onChanged: () => void }) {
  const { t } = useI18n();
  const list = useLoad(
    () => get<{ available: boolean; passkeys: { id: string; name: string; created_at: string; last_used_at: string | null }[] }>("/api/v1/me/passkeys"),
    [],
  );
  const [adding, setAdding] = useState(false);
  if (!list.data) return <Loading of={list} />;
  const usable = list.data.available && passkeysSupported();
  const changed = () => {
    list.reload();
    onChanged();
  };
  return (
    <section className="card">
      <h2>{t("passkey.title")}</h2>
      <p className="hint">{usable ? t("passkey.hint") : t("passkey.unavailable")}</p>
      {list.data.passkeys.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("passkey.name")}</th>
              <th>{t("passkey.added")}</th>
              <th>{t("passkey.lastUsed")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.data.passkeys.map((passkey) => (
              <tr key={passkey.id}>
                <td>{passkey.name}</td>
                <td>
                  <Time at={passkey.created_at} />
                </td>
                <td>{passkey.last_used_at ? <Time at={passkey.last_used_at} /> : t("passkey.neverUsed")}</td>
                <td>
                  <ConfirmButton
                    title={t("passkey.remove")}
                    message={t("passkey.removeAsk", { name: passkey.name })}
                    confirmLabel={t("common.remove")}
                    kind="danger"
                    action={async () => {
                      await del(`/api/v1/me/passkeys/${passkey.id}`);
                      changed();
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
      {usable && (
        <div className="actions">
          <Button onClick={() => setAdding(true)}>{t("passkey.add")}</Button>
        </div>
      )}
      {adding && (
        <Dialog title={t("passkey.add")} onClose={() => setAdding(false)}>
          <PasskeySetup
            onAdded={() => {
              setAdding(false);
              changed();
            }}
          />
        </Dialog>
      )}
    </section>
  );
}

function Devices({ session }: { session: Session }) {
  const { t } = useI18n();
  const sessions = useLoad(
    () => get<{ sessions: { id: string; ip: string | null; user_agent: string | null; last_seen_at: string; created_at: string; current: boolean }[] }>("/api/v1/me/sessions"),
    [],
  );
  const end = useAction();
  if (!sessions.data) return <Loading of={sessions} />;
  return (
    <section className="card">
      <p className="hint">{t("devices.intro")}</p>
      <ErrorText error={end.error} />
      <ul className="plain">
        {sessions.data.sessions.map((item) => (
          <li key={item.id} className="row">
            <span>
              {item.user_agent ?? t("devices.unknown")}
              {item.current && <span className="badge">{t("devices.thisOne")}</span>}
              <div className="hint">
                {item.ip ?? "—"} · {t("devices.lastUsed")} <Time at={item.last_seen_at} zone={session.account.timezone} />
              </div>
            </span>
            {!item.current && (
              <Button disabled={end.busy} onClick={() => end.run(async () => (await del(`/api/v1/me/sessions/${item.id}`), sessions.reload()))}>
                {t("devices.signOut")}
              </Button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Tokens({ session }: { session: Session }) {
  const { t } = useI18n();
  const tokens = useLoad(
    () => get<{ tokens: { id: string; name: string; capabilities: string[] | null; node_name: string | null; expires_at: string | null; expired: boolean; last_used_at: string | null }[] }>("/api/v1/me/tokens"),
    [],
  );
  const registry = useLoad(() => get<Registry>("/api/v1/registry"), []);
  const [form, setForm] = useState({ name: "", days: "90", capabilities: [] as string[] });
  const [created, setCreated] = useState<string | null>(null);
  const create = useAction();
  if (!tokens.data || !registry.data) return <Loading of={tokens.error ? tokens : registry} />;
  return (
    <>
      <section className="card">
        <p className="hint">{t("tokens.intro")}</p>
        {tokens.data.tokens.length === 0 && <p className="muted">{t("tokens.none")}</p>}
        <ul className="plain">
          {tokens.data.tokens.map((token) => (
            <li key={token.id} className="row">
              <span>
                {token.name} {token.expired && <span className="badge">{t("grants.expired")}</span>}
                <div className="hint">
                  {token.capabilities ? token.capabilities.map((key) => label(t, "capability", key)).join(", ") : t("tokens.anyCapability")}
                  {" · "}
                  {token.node_name ?? t("tokens.wholeTree")}
                  {" · "}
                  {t("tokens.lastUsed")} <Time at={token.last_used_at} zone={session.account.timezone} />
                </div>
              </span>
              <ConfirmButton
                title={t("tokens.revoke")}
                message={t("tokens.revokeAsk", { name: token.name })}
                confirmLabel={t("tokens.revoke")}
                kind="danger"
                action={async () => {
                  await del(`/api/v1/me/tokens/${token.id}`);
                  tokens.reload();
                }}
              >
                {t("tokens.revoke")}
              </ConfirmButton>
            </li>
          ))}
        </ul>
      </section>
      <section className="card">
        <h2>{t("tokens.new")}</h2>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            await create.run(async () => {
              const body = { name: form.name, expires_in_days: Number(form.days), capabilities: form.capabilities.length ? form.capabilities : null };
              setCreated((await post<{ token: string }>("/api/v1/me/tokens", body)).token);
              setForm({ ...form, name: "" });
              tokens.reload();
            });
          }}
        >
          <div className="grid">
            <Field label={t("tokens.name")}>
              <TextInput value={form.name} onChange={(name) => setForm({ ...form, name })} required />
            </Field>
            <Field label={t("tokens.days")}>
              <TextInput value={form.days} onChange={(days) => setForm({ ...form, days })} inputMode="numeric" required />
            </Field>
          </div>
          <div className="field">
            <span className="field-label">{t("tokens.scope")}</span>
            <div className="checks">
              {registry.data.capabilities.map((capability) => (
                <label key={capability.key} className="check">
                  <input
                    type="checkbox"
                    checked={form.capabilities.includes(capability.key)}
                    onChange={(event) =>
                      setForm({
                        ...form,
                        capabilities: event.target.checked ? [...form.capabilities, capability.key] : form.capabilities.filter((key) => key !== capability.key),
                      })
                    }
                  />
                  {label(t, "capability", capability.key)}
                </label>
              ))}
            </div>
            <span className="hint">{t("tokens.scopeHint")}</span>
          </div>
          <ErrorText error={create.error} />
          <div className="actions">
            <Button type="submit" kind="primary" disabled={create.busy}>
              {t("tokens.create")}
            </Button>
          </div>
        </form>
        {created && (
          <Dialog title={t("tokens.createdTitle")} onClose={() => setCreated(null)}>
            <p>{t("tokens.createdOnce")}</p>
            <Copyable text={created} />
            <div className="actions">
              <Button kind="primary" onClick={() => setCreated(null)}>
                {t("common.close")}
              </Button>
            </div>
          </Dialog>
        )}
      </section>
    </>
  );
}

function Notifications({ session }: { session: Session }) {
  const { t } = useI18n();
  const list = useLoad(
    () => get<{ unread: number; notifications: { id: string; read: boolean; event: EventRow & { actor: string | null } }[] }>("/api/v1/me/notifications"),
    [],
  );
  if (!list.data) return <Loading of={list} />;
  return (
    <section className="card">
      {list.data.notifications.length === 0 && <p className="muted">{t("notifications.none")}</p>}
      <ul className="plain">
        {list.data.notifications.map((item) => (
          <li key={item.id} className={item.read ? "muted" : undefined}>
            <strong>{label(t, "event", item.event.type)}</strong>
            {item.event.actor && ` — ${item.event.actor}`}
            <div className="hint">
              <Time at={item.event.at} zone={session.account.timezone} />
            </div>
          </li>
        ))}
      </ul>
      {list.data.unread > 0 && (
        <div className="actions">
          <Button onClick={async () => (await post("/api/v1/me/notifications/read"), list.reload())}>{t("notifications.markRead")}</Button>
        </div>
      )}
    </section>
  );
}
