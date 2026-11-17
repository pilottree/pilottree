// The few building blocks every page is made of.
import { type ReactNode, useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";

import { ApiError } from "./api";
import { label, useI18n } from "./i18n";

// ── routing: the address bar is the state ───────────────────────────────

function subscribe(listener: () => void) {
  window.addEventListener("popstate", listener);
  return () => window.removeEventListener("popstate", listener);
}

export function usePath(): string {
  return useSyncExternalStore(subscribe, () => window.location.pathname);
}

export function navigate(path: string, replace = false) {
  if (path === window.location.pathname) return;
  if (replace) window.history.replaceState(null, "", path);
  else window.history.pushState(null, "", path);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

export function Link(props: { to: string; children: ReactNode; className?: string; current?: boolean }) {
  return (
    <a
      href={props.to}
      className={props.className}
      aria-current={props.current ? "page" : undefined}
      onClick={(event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        navigate(props.to);
      }}
    >
      {props.children}
    </a>
  );
}

// ── loading and doing ───────────────────────────────────────────────────

export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [state, setState] = useState<{ data?: T; error?: unknown; loading: boolean }>({ loading: true });
  const [version, setVersion] = useState(0);
  useEffect(() => {
    let current = true;
    setState((previous) => ({ ...previous, loading: true }));
    load().then(
      (data) => current && setState({ data, loading: false }),
      (error) => current && setState({ error, loading: false }),
    );
    return () => {
      current = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, version]);
  const reload = useCallback(() => setVersion((v) => v + 1), []);
  return { ...state, reload };
}

/** Like `useLoad`, and again every so often: for what changes by itself. */
export function usePoll<T>(load: () => Promise<T>, deps: unknown[], everyMs: number) {
  const state = useLoad(load, deps);
  const { reload } = state;
  useEffect(() => {
    const timer = setInterval(reload, everyMs);
    return () => clearInterval(timer);
  }, [reload, everyMs]);
  return state;
}

/** Runs something the person asked for, and keeps what went wrong for showing. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = useCallback(async (action: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      await action();
      return true;
    } catch (caught) {
      setError(caught);
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { run, busy, error, clear: () => setError(null) };
}

export function ErrorText({ error }: { error: unknown }) {
  const { t } = useI18n();
  if (!error) return null;
  const text =
    error instanceof ApiError
      ? t.has(`error.${error.code}`)
        ? t(`error.${error.code}`)
        : error.message
      : t("error.network");
  return (
    <p className="error" role="alert">
      {text}
    </p>
  );
}

export function Loading({ of }: { of: { loading: boolean; error?: unknown; data?: unknown } }) {
  const { t } = useI18n();
  if (of.error) return <ErrorText error={of.error} />;
  if (of.loading && of.data === undefined) return <p className="muted">{t("common.loading")}</p>;
  return null;
}

// ── controls ────────────────────────────────────────────────────────────

export function Button(props: {
  children: ReactNode;
  onClick?: () => void;
  kind?: "primary" | "danger" | "plain";
  type?: "button" | "submit";
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      type={props.type ?? "button"}
      className={`button ${props.kind ?? "plain"}`}
      onClick={props.onClick}
      disabled={props.disabled}
      title={props.title}
    >
      {props.children}
    </button>
  );
}

export function Field(props: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span className="field-label">{props.label}</span>
      {props.children}
      {props.hint && <span className="hint">{props.hint}</span>}
    </label>
  );
}

export function TextInput(props: {
  value: string;
  onChange: (value: string) => void;
  type?: string;
  autoComplete?: string;
  required?: boolean;
  autoFocus?: boolean;
  inputMode?: "numeric" | "text";
  placeholder?: string;
}) {
  return (
    <input
      type={props.type ?? "text"}
      value={props.value}
      onChange={(event) => props.onChange(event.target.value)}
      autoComplete={props.autoComplete ?? "off"}
      required={props.required}
      autoFocus={props.autoFocus}
      inputMode={props.inputMode}
      placeholder={props.placeholder}
    />
  );
}

export function Select(props: {
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string; group?: string }[];
  disabled?: boolean;
}) {
  const groups = [...new Set(props.options.map((option) => option.group ?? ""))];
  const render = (group: string) =>
    props.options
      .filter((option) => (option.group ?? "") === group)
      .map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ));
  return (
    <select value={props.value} onChange={(event) => props.onChange(event.target.value)} disabled={props.disabled}>
      {groups.map((group) =>
        group === "" ? (
          render(group)
        ) : (
          <optgroup key={group} label={group}>
            {render(group)}
          </optgroup>
        ),
      )}
    </select>
  );
}

export function Dialog(props: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      className={props.wide ? "wide" : undefined}
      onClose={props.onClose}
      onClick={(event) => event.target === ref.current && props.onClose()}
    >
      <div className="dialog-body">
        <h2>{props.title}</h2>
        {props.children}
      </div>
    </dialog>
  );
}

/** A button that asks before it acts. */
export function ConfirmButton(props: {
  children: ReactNode;
  title: string;
  message: string;
  confirmLabel: string;
  kind?: "primary" | "danger" | "plain";
  action: () => Promise<unknown>;
  disabled?: boolean;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const { run, busy, error, clear } = useAction();
  const close = () => {
    clear();
    setOpen(false);
  };
  return (
    <>
      <Button kind={props.kind} onClick={() => setOpen(true)} disabled={props.disabled}>
        {props.children}
      </Button>
      {open && (
        <Dialog title={props.title} onClose={close}>
          <p>{props.message}</p>
          <ErrorText error={error} />
          <div className="actions">
            <Button onClick={close}>{t("common.cancel")}</Button>
            <Button
              kind={props.kind === "plain" ? "primary" : (props.kind ?? "primary")}
              disabled={busy}
              onClick={async () => (await run(props.action)) && close()}
            >
              {props.confirmLabel}
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}

export function Tabs(props: { tabs: { id: string; label: string; to: string }[]; current: string }) {
  return (
    <nav className="tabs">
      {props.tabs.map((tab) => (
        <Link key={tab.id} to={tab.to} current={tab.id === props.current}>
          {tab.label}
        </Link>
      ))}
    </nav>
  );
}

export function EffectBadge({ effect }: { effect: string }) {
  const { t } = useI18n();
  return <span className={`badge effect-${effect}`}>{label(t, "effect", effect)}</span>;
}

export function Time({ at, zone }: { at: string | null | undefined; zone?: string }) {
  const { locale } = useI18n();
  if (!at) return <span className="muted">—</span>;
  const date = new Date(at);
  let text: string;
  try {
    text = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: zone }).format(date);
  } catch {
    text = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(date);
  }
  return <time dateTime={at}>{text}</time>;
}

/** Text to be copied exactly: a link, a token, a code. */
export function Copyable({ text }: { text: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <div className="copyable">
      <code>{text}</code>
      <Button
        onClick={async () => {
          await navigator.clipboard.writeText(text);
          setCopied(true);
        }}
      >
        {copied ? t("common.copied") : t("common.copy")}
      </Button>
    </div>
  );
}
