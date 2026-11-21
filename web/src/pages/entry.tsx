// Getting in: first start, signing in, the second factor, an invitation.
import qrcode from "qrcode-generator";
import { type ReactNode, useMemo, useState } from "react";

import { type AuthState, get, post } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ErrorText, Field, Loading, TextInput, useAction, useLoad, usePoll } from "../ui";
import { ServerSwitch } from "../servers";
import { addPasskey, passkeysSupported, presentPasskey } from "../webauthn";

function Entry(props: { title: string; children: ReactNode }) {
  return (
    <main className="entry">
      <h1>PilotTree</h1>
      <section className="card">
        <h2>{props.title}</h2>
        {props.children}
      </section>
      <p className="entry-server">
        <ServerSwitch />
      </p>
    </main>
  );
}

export function SetupPage({ first, onDone }: { first: boolean; onDone: () => void }) {
  const { t } = useI18n();
  const [form, setForm] = useState({ code: "", username: "", display_name: "", password: "", project_name: "" });
  const set = (field: keyof typeof form) => (value: string) => setForm((current) => ({ ...current, [field]: value }));
  const { run, busy, error } = useAction();
  return (
    <Entry title={first ? t("setup.title") : t("setup.recoverTitle")}>
      <p>{first ? t("setup.intro") : t("setup.recoverIntro")}</p>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => post("/api/v1/setup/admin", { ...form, project_name: first ? form.project_name : null }))) onDone();
        }}
      >
        <Field label={t("setup.code")} hint={t("setup.codeHint")}>
          <TextInput value={form.code} onChange={set("code")} required autoFocus />
        </Field>
        {first && (
          <Field label={t("setup.projectName")}>
            <TextInput value={form.project_name} onChange={set("project_name")} required />
          </Field>
        )}
        <Field label={t("entry.username")} hint={t("entry.usernameHint")}>
          <TextInput value={form.username} onChange={set("username")} autoComplete="username" required />
        </Field>
        <Field label={t("entry.displayName")}>
          <TextInput value={form.display_name} onChange={set("display_name")} autoComplete="name" required />
        </Field>
        <Field label={t("entry.password")} hint={t("entry.passwordHint")}>
          <TextInput type="password" value={form.password} onChange={set("password")} autoComplete="new-password" required />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy}>
            {t("common.continue")}
          </Button>
        </div>
      </form>
    </Entry>
  );
}

interface Demonstration {
  people: { username: string; name: string; part: string }[];
  ready: boolean;
  machine_online: boolean;
  story_told: boolean;
  story_stopped: boolean;
}

/** A demonstration has no sign-in: whoever is here chooses who to be. */
export function DemoPage({ onDone }: { onDone: () => void }) {
  const { t } = useI18n();
  const demo = usePoll(() => get<Demonstration>("/api/v1/demo"), [], 2000);
  const { run, busy, error } = useAction();
  if (!demo.data) {
    return (
      <Entry title={t("demo.title")}>
        <Loading of={demo} />
      </Entry>
    );
  }
  return (
    <Entry title={t("demo.title")}>
      <p>{t("demo.intro")}</p>
      <p className="error" data-testid="demo-warning">
        {t("demo.warning")}
      </p>
      {!demo.data.ready ? (
        <p className="muted" data-testid="demo-unready">
          {t("demo.gettingReady")}
        </p>
      ) : (
        <>
          <ul className="demo-people" data-testid="demo-people">
            {demo.data.people.map((person) => (
              <li key={person.username}>
                <div>
                  <strong>{person.name}</strong>
                  <p className="muted">{label(t, "demo.part", person.part)}</p>
                </div>
                <Button
                  kind="primary"
                  disabled={busy}
                  onClick={async () => {
                    if (await run(() => post("/api/v1/demo/sign-in", { username: person.username }))) onDone();
                  }}
                >
                  {t("demo.be", { name: person.name.split(" ")[0] ?? person.name })}
                </Button>
              </li>
            ))}
          </ul>
          <p className="muted" data-testid="demo-progress">
            {demo.data.story_told
              ? t("demo.storyTold")
              : demo.data.story_stopped
                ? t("demo.storyStopped")
                : demo.data.machine_online
                  ? t("demo.storyComing")
                  : t("demo.machineWaiting")}
          </p>
        </>
      )}
      <ErrorText error={error} />
      <p className="muted">{t("demo.end")}</p>
    </Entry>
  );
}

export function LoginPage({ onDone, note }: { onDone: () => void; note?: ReactNode }) {
  const { t } = useI18n();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const { run, busy, error } = useAction();
  return (
    <Entry title={t("login.title")}>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => post("/api/v1/auth/login", { username, password }))) onDone();
        }}
      >
        <Field label={t("entry.username")}>
          <TextInput value={username} onChange={setUsername} autoComplete="username" required autoFocus />
        </Field>
        <Field label={t("entry.password")}>
          <TextInput type="password" value={password} onChange={setPassword} autoComplete="current-password" required />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy}>
            {t("login.submit")}
          </Button>
        </div>
      </form>
      {note && <p className="muted">{note}</p>}
    </Entry>
  );
}

export function SecondFactorPage({ auth, onDone }: { auth: AuthState; onDone: () => void }) {
  const { t } = useI18n();
  const methods = auth.methods ?? ["totp", "recovery_code"];
  const passkey = methods.includes("passkey") && passkeysSupported();
  const app = methods.includes("totp");
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(!app);
  const { run, busy, error, clear } = useAction();
  const usePasskey = async () => {
    if (await run(() => presentPasskey("/api/v1/auth/login/passkey"))) onDone();
  };
  return (
    <Entry title={t("login.secondTitle")}>
      {passkey && (
        <>
          <p>{t("login.passkeyIntro")}</p>
          <div className="actions wrap">
            <Button kind="primary" onClick={usePasskey} disabled={busy}>
              {t("login.usePasskey")}
            </Button>
          </div>
          <p className="muted">{t("login.orCode")}</p>
        </>
      )}
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const path = recovery ? "/api/v1/auth/login/recovery" : "/api/v1/auth/login/totp";
          if (await run(() => post(path, { code }))) onDone();
        }}
      >
        <Field label={recovery ? t("login.recoveryCode") : t("entry.code")} hint={recovery ? t("login.recoveryHint") : t("login.codeHint")}>
          <TextInput value={code} onChange={setCode} autoComplete="one-time-code" inputMode={recovery ? "text" : "numeric"} required autoFocus={!passkey} />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button
            onClick={async () => {
              await post("/api/v1/auth/logout").catch(() => {});
              onDone();
            }}
          >
            {t("common.cancel")}
          </Button>
          {app && (
            <Button
              onClick={() => {
                setRecovery(!recovery);
                setCode("");
                clear();
              }}
            >
              {recovery ? t("login.useApp") : t("login.useRecovery")}
            </Button>
          )}
          <Button type="submit" kind={passkey ? "plain" : "primary"} disabled={busy}>
            {t("login.submit")}
          </Button>
        </div>
      </form>
    </Entry>
  );
}

/** Naming a new passkey and letting the device make it. */
export function PasskeySetup(props: { onAdded: (result: { recovery_codes?: string[] }) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const { run, busy, error } = useAction();
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault();
        await run(async () => props.onAdded(await addPasskey(name)));
      }}
    >
      <p>{t("passkey.intro")}</p>
      <Field label={t("passkey.name")} hint={t("passkey.nameHint")}>
        <TextInput value={name} onChange={setName} required autoFocus />
      </Field>
      <ErrorText error={error} />
      <div className="actions">
        <Button type="submit" kind="primary" disabled={busy}>
          {t("passkey.add")}
        </Button>
      </div>
    </form>
  );
}

/** The authenticator app's secret as a QR code and as text, and the first code from it. */
export function TotpSetup(props: { onConfirmed: (result: { recovery_codes?: string[] }) => void }) {
  const { t } = useI18n();
  const begun = useLoad(() => post<{ secret: string; uri: string }>("/api/v1/me/totp/begin"), []);
  const [code, setCode] = useState("");
  const { run, busy, error } = useAction();
  const image = useMemo(() => {
    if (!begun.data) return null;
    const qr = qrcode(0, "M");
    qr.addData(begun.data.uri);
    qr.make();
    return qr.createDataURL(5, 8);
  }, [begun.data]);
  if (!begun.data) return <Loading of={begun} />;
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault();
        await run(async () => props.onConfirmed(await post("/api/v1/me/totp/confirm", { code })));
      }}
    >
      <p>{t("enroll.scan")}</p>
      {image && <img className="qr" src={image} alt={t("enroll.qrAlt")} />}
      <Field label={t("enroll.secret")} hint={t("enroll.secretHint")}>
        <code className="secret">{begun.data.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
      </Field>
      <Field label={t("entry.code")} hint={t("login.codeHint")}>
        <TextInput value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" required autoFocus />
      </Field>
      <ErrorText error={error} />
      <div className="actions">
        <Button type="submit" kind="primary" disabled={busy}>
          {t("enroll.confirm")}
        </Button>
      </div>
    </form>
  );
}

export function RecoveryCodes({ codes, onSaved }: { codes: string[]; onSaved: () => void }) {
  const { t } = useI18n();
  return (
    <>
      <p>{t("enroll.recoveryIntro")}</p>
      <ul className="codes">
        {codes.map((code) => (
          <li key={code}>
            <code>{code}</code>
          </li>
        ))}
      </ul>
      <div className="actions">
        <Button onClick={() => navigator.clipboard.writeText(codes.join("\n"))}>{t("common.copy")}</Button>
        <Button kind="primary" onClick={onSaved}>
          {t("enroll.saved")}
        </Button>
      </div>
    </>
  );
}

export function EnrollPage({ auth, onDone }: { auth: AuthState; onDone: () => void }) {
  const { t } = useI18n();
  const [codes, setCodes] = useState<string[] | null>(null);
  const passkeys = Boolean(auth.passkeys_available) && passkeysSupported();
  const [method, setMethod] = useState<"app" | "passkey">("app");
  const done = (result: { recovery_codes?: string[] }) => setCodes(result.recovery_codes ?? []);
  return (
    <Entry title={codes ? t("enroll.recoveryTitle") : t("enroll.title")}>
      {codes ? (
        <RecoveryCodes codes={codes} onSaved={onDone} />
      ) : (
        <>
          <p>{passkeys ? t("enroll.introEither") : t("enroll.intro")}</p>
          {passkeys && (
            <div className="actions wrap">
              <Button kind={method === "app" ? "primary" : "plain"} onClick={() => setMethod("app")}>
                {t("enroll.useApp")}
              </Button>
              <Button kind={method === "passkey" ? "primary" : "plain"} onClick={() => setMethod("passkey")}>
                {t("enroll.usePasskey")}
              </Button>
            </div>
          )}
          {method === "passkey" ? <PasskeySetup onAdded={done} /> : <TotpSetup onConfirmed={done} />}
        </>
      )}
    </Entry>
  );
}

export function InvitePage({ token, onDone }: { token: string; onDone: () => void }) {
  const { t } = useI18n();
  const info = useLoad(
    () => get<{ kind: "new" | "reset"; display_name: string | null; username: string | null }>(`/api/v1/invites/${encodeURIComponent(token)}`),
    [token],
  );
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const { run, busy, error } = useAction();
  if (info.error) {
    return (
      <Entry title={t("invite.title")}>
        <p>{t("invite.invalid")}</p>
      </Entry>
    );
  }
  if (!info.data) {
    return (
      <Entry title={t("invite.title")}>
        <Loading of={info} />
      </Entry>
    );
  }
  const reset = info.data.kind === "reset";
  return (
    <Entry title={reset ? t("invite.resetTitle") : t("invite.title")}>
      <p>{reset ? t("invite.resetIntro", { username: info.data.username ?? "" }) : t("invite.intro")}</p>
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          const body = { token, username, display_name: displayName ?? info.data?.display_name ?? username, password };
          if (await run(() => post("/api/v1/invites/accept", body))) onDone();
        }}
      >
        {!reset && (
          <>
            <Field label={t("entry.username")} hint={t("entry.usernameHint")}>
              <TextInput value={username} onChange={setUsername} autoComplete="username" required autoFocus />
            </Field>
            <Field label={t("entry.displayName")}>
              <TextInput value={displayName ?? info.data.display_name ?? ""} onChange={setDisplayName} autoComplete="name" required />
            </Field>
          </>
        )}
        <Field label={t("entry.password")} hint={t("entry.passwordHint")}>
          <TextInput type="password" value={password} onChange={setPassword} autoComplete="new-password" required />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button type="submit" kind="primary" disabled={busy}>
            {t("common.continue")}
          </Button>
        </div>
      </form>
    </Entry>
  );
}
