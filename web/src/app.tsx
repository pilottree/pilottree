// What is shown depends on how far signing in has got, then on the address.
import { useCallback, useEffect, useMemo, useState } from "react";

import { type AuthState, type Tree, ApiError, get, onReauthRequired, onSessionEnded, patch, post } from "./api";
import { I18n, LOCALES, type Locale, initialLocale, translator, useI18n } from "./i18n";
import { AccountPage } from "./pages/account";
import { AdminPage } from "./pages/admin";
import { BrowserPage, EntrancesPage } from "./pages/browser";
import { DemoPage, EnrollPage, InvitePage, LoginPage, SecondFactorPage, SetupPage } from "./pages/entry";
import { DeliveriesPage, DeliveryPage, WorkItemPage, WorkPage } from "./pages/delivery";
import { BatchesPage } from "./pages/batches";
import { ApprovalsPage, OperationPage, StopBar } from "./pages/operations";
import { RolesPage } from "./pages/roles";
import { HomePage, SessionPage, TakeHandoverPage } from "./pages/sessions";
import { FoundPage, IncidentPage, IncidentsPage, MapPage } from "./pages/map";
import { MemoryEntryPage, MemoryPage } from "./pages/memory";
import { TimelinePage, TurnPage } from "./pages/timeline";
import { TreePage } from "./pages/tree";
import { ServerSwitch } from "./servers";
import { Button, Dialog, ErrorText, Field, Link, Loading, TextInput, navigate, useAction, useLoad, usePath, usePoll } from "./ui";
import { passkeysSupported, presentPasskey } from "./webauthn";

export interface Session {
  account: NonNullable<AuthState["account"]>;
  refresh: () => void;
}

export function App() {
  const [locale, setLocaleState] = useState<Locale>(initialLocale);
  const i18n = useMemo(() => {
    const setLocale = (next: Locale) => {
      localStorage.setItem("pilottree.locale", next);
      setLocaleState(next);
    };
    return { locale, t: translator(locale), setLocale };
  }, [locale]);
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  return (
    <I18n.Provider value={i18n}>
      <Gate />
    </I18n.Provider>
  );
}

function Gate() {
  const { t } = useI18n();
  const path = usePath();
  const auth = useLoad(() => get<AuthState>("/api/v1/auth/state"), []);
  const setup = useLoad(() => get<{ initialized: boolean; recovery_pending: boolean; demo?: boolean }>("/api/v1/setup/status"), []);
  useEffect(() => onSessionEnded(auth.reload), [auth.reload]);
  // Once signed in, the pages for getting in have nothing left to show.
  const signedIn = auth.data?.stage === "full";
  useEffect(() => {
    if (signedIn && (path === "/login" || path === "/setup" || path.startsWith("/invite/"))) navigate("/", true);
  }, [signedIn, path]);

  if (!auth.data || !setup.data) {
    return (
      <main className="entry">
        <Loading of={auth.error ? auth : setup} />
      </main>
    );
  }
  const stage = auth.data.stage;
  const refresh = () => {
    auth.reload();
    setup.reload();
  };

  if (stage === "enroll") return <EnrollPage auth={auth.data} onDone={refresh} />;
  if (stage === "second_factor") return <SecondFactorPage auth={auth.data} onDone={refresh} />;
  if (stage === "full" && auth.data.account) {
    const passkey = Boolean(auth.data.methods?.includes("passkey"));
    return <Console session={{ account: auth.data.account, refresh }} passkey={passkey} demo={Boolean(setup.data.demo)} />;
  }
  // A demonstration has made-up people and no sign-in: a visitor chooses who to be.
  if (setup.data.demo) return <DemoPage onDone={refresh} />;
  if (path.startsWith("/invite/")) return <InvitePage token={path.slice("/invite/".length)} onDone={refresh} />;
  if (!setup.data.initialized || (path === "/setup" && setup.data.recovery_pending)) {
    return <SetupPage first={!setup.data.initialized} onDone={refresh} />;
  }
  return (
    <LoginPage
      onDone={refresh}
      note={setup.data.recovery_pending ? <Link to="/setup">{t("setup.recoverLink")}</Link> : undefined}
    />
  );
}

function Console({ session, passkey, demo }: { session: Session; passkey: boolean; demo: boolean }) {
  const { t, locale, setLocale } = useI18n();
  const path = usePath();
  const section = path.split("/")[1] ?? "";
  const notifications = useLoad(() => get<{ unread: number }>("/api/v1/me/notifications"), [path]);
  // What waits for this person's yes or no is said on every page.
  const queue = usePoll(() => get<{ waiting: { can: { decide: boolean } }[] }>("/api/v1/approvals"), [path], 8000);
  const toDecide = queue.data?.waiting.filter((op) => op.can.decide).length ?? 0;
  const incidents = usePoll(() => get<{ incidents: unknown[] }>("/api/v1/incidents"), [path], 30000);
  const openIncidents = incidents.data?.incidents.length ?? 0;
  // The cord for the whole project hangs from the root.
  const tree = useLoad(() => get<Tree>("/api/v1/tree"), []);
  const root = tree.data?.nodes.find((node) => node.id === tree.data?.root);

  // The account's own language wins over the browser's, once.
  useEffect(() => {
    const preferred = session.account.locale;
    if ((preferred === "en" || preferred === "zh-TW") && !localStorage.getItem("pilottree.locale")) setLocale(preferred);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const chooseLocale = async (next: Locale) => {
    setLocale(next);
    await patch("/api/v1/me", { locale: next }).catch(() => {});
  };
  const signOut = async () => {
    await post("/api/v1/auth/logout").catch(() => {});
    session.refresh();
  };

  const links = [
    { to: "/", label: t("nav.home"), on: section === "" || section === "session" || section === "handover" },
    {
      to: "/approvals",
      label: toDecide > 0 ? `${t("nav.approvals")} (${toDecide})` : t("nav.approvals"),
      on: section === "approvals" || section === "batches",
    },
    { to: "/timeline", label: t("nav.timeline"), on: section === "timeline" || section === "turn" },
    { to: "/deliveries", label: t("nav.deliveries"), on: section === "deliveries" || section === "delivery" },
    { to: "/work", label: t("nav.work"), on: section === "work" },
    { to: "/memory", label: t("nav.memory"), on: section === "memory" },
    { to: "/incidents", label: openIncidents > 0 ? `${t("nav.incidents")} (${openIncidents})` : t("nav.incidents"), on: section === "incidents" },
    { to: "/tree", label: t("nav.tree"), on: ["tree", "node", "map", "found"].includes(section) },
    { to: "/browser", label: t("nav.browser"), on: section === "browser" || section === "entrances" },
    { to: "/roles", label: t("nav.roles"), on: section === "roles" },
    ...(session.account.platform_admin ? [{ to: "/admin", label: t("nav.admin"), on: section === "admin" }] : []),
    {
      to: "/account",
      label: notifications.data?.unread ? `${t("nav.account")} (${notifications.data.unread})` : t("nav.account"),
      on: section === "account",
    },
  ];
  return (
    <>
      {demo && (
        <div className="demo-banner" data-testid="demo-banner">
          {t("demo.banner", { name: session.account.display_name })}{" "}
          <button type="button" className="linklike" onClick={signOut}>
            {t("demo.beSomeoneElse")}
          </button>
        </div>
      )}
      <header className="top">
        <Link to="/" className="brand">
          PilotTree
        </Link>
        <nav>
          {links.map((link) => (
            <Link key={link.to} to={link.to} current={link.on}>
              {link.label}
            </Link>
          ))}
        </nav>
        <div className="who">
          <StopBar root={root && !root.placeholder ? root.id : null} rootName={root?.name ?? ""} />
          <ServerSwitch compact />
          <select value={locale} onChange={(event) => chooseLocale(event.target.value as Locale)} aria-label={t("nav.language")}>
            {LOCALES.map((option) => (
              <option key={option.id} value={option.id}>
                {option.name}
              </option>
            ))}
          </select>
          <span className="muted">{session.account.display_name}</span>
          <Button onClick={signOut}>{t("nav.signOut")}</Button>
        </div>
      </header>
      <main className="page">
        {section === "roles" ? (
          <RolesPage />
        ) : section === "admin" && session.account.platform_admin ? (
          <AdminPage session={session} path={path} />
        ) : section === "account" ? (
          <AccountPage session={session} path={path} />
        ) : section === "approvals" ? (
          <ApprovalsPage />
        ) : section === "batches" ? (
          <BatchesPage />
        ) : section === "operation" ? (
          <OperationPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "timeline" ? (
          <TimelinePage me={session.account.id} />
        ) : section === "turn" ? (
          <TurnPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "deliveries" ? (
          <DeliveriesPage />
        ) : section === "delivery" ? (
          <DeliveryPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "work" && path.split("/")[2] ? (
          <WorkItemPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "work" ? (
          <WorkPage />
        ) : section === "map" ? (
          <MapPage />
        ) : section === "found" ? (
          <FoundPage key={path.split("/")[2] ?? ""} machine={path.split("/")[2] ?? ""} />
        ) : section === "incidents" && path.split("/")[2] ? (
          <IncidentPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "incidents" ? (
          <IncidentsPage />
        ) : section === "memory" && path.split("/")[2] ? (
          <MemoryEntryPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "memory" ? (
          <MemoryPage />
        ) : section === "browser" ? (
          <BrowserPage session={session} />
        ) : section === "entrances" ? (
          <EntrancesPage />
        ) : section === "handover" ? (
          <TakeHandoverPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : section === "" ? (
          <HomePage />
        ) : section === "session" ? (
          <SessionPage key={path.split("/")[2]} id={path.split("/")[2] ?? ""} />
        ) : (
          <TreePage session={session} path={path} />
        )}
      </main>
      <ReauthHost passkey={passkey} demo={demo} />
    </>
  );
}

/** Asks for the password and a fresh code when the server wants identity confirmed. */
function ReauthHost({ passkey, demo }: { passkey: boolean; demo: boolean }) {
  const { t } = useI18n();
  const [pending, setPending] = useState<((confirmed: boolean) => void) | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const { run, busy, error, clear } = useAction();

  const ask = useCallback(() => new Promise<boolean>((resolve) => setPending(() => resolve)), []);
  useEffect(() => onReauthRequired(ask), [ask]);

  if (!pending) return null;
  const finish = (confirmed: boolean) => {
    pending(confirmed);
    setPending(null);
    setPassword("");
    setCode("");
    clear();
  };
  // The dialog is itself the answer to "confirm your identity".
  const unlessAskedAgain = async (attempt: () => Promise<unknown>) => {
    try {
      await attempt();
    } catch (caught) {
      if (caught instanceof ApiError && caught.code === "reauth_required") return;
      throw caught;
    }
  };
  // In a demonstration nobody has a password: what would ask for one says
  // that it would, and goes on.
  if (demo) {
    return (
      <Dialog title={t("reauth.title")} onClose={() => finish(false)}>
        <p>{t("demo.confirmWhy")}</p>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={() => finish(false)}>{t("common.cancel")}</Button>
          <Button
            kind="primary"
            disabled={busy}
            onClick={async () => {
              if (await run(() => unlessAskedAgain(() => post("/api/v1/demo/confirm")))) finish(true);
            }}
          >
            {t("reauth.confirm")}
          </Button>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog title={t("reauth.title")} onClose={() => finish(false)}>
      {passkey && passkeysSupported() && (
        <>
          <p>{t("reauth.whyPasskey")}</p>
          <div className="actions wrap">
            <Button
              kind="primary"
              disabled={busy}
              onClick={async () => {
                if (await run(() => unlessAskedAgain(() => presentPasskey("/api/v1/auth/reauth/passkey")))) finish(true);
              }}
            >
              {t("login.usePasskey")}
            </Button>
          </div>
          <p className="muted">{t("login.orCode")}</p>
        </>
      )}
      <form
        onSubmit={async (event) => {
          event.preventDefault();
          if (await run(() => unlessAskedAgain(() => post("/api/v1/auth/reauth", { password, code })))) finish(true);
        }}
      >
        <p>{t("reauth.why")}</p>
        <Field label={t("entry.password")}>
          <TextInput type="password" value={password} onChange={setPassword} autoComplete="current-password" required autoFocus />
        </Field>
        <Field label={t("entry.code")}>
          <TextInput value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" required />
        </Field>
        <ErrorText error={error} />
        <div className="actions">
          <Button onClick={() => finish(false)}>{t("common.cancel")}</Button>
          <Button type="submit" kind="primary" disabled={busy}>
            {t("reauth.confirm")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
