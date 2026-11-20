// The servers this client knows, and going from one to another.
//
// A project is a server (SPEC §3): its console is served by it, and
// nothing of one server is shown beside another's. What a client keeps
// is only a list of where the others are — in the browser, per place it
// is opened from. A page cannot read what another server's page kept, so
// the list travels along when one switches: in the part of the address
// after the `#`, which is sent to no server. Arriving with entries this
// place has not seen, one is asked before any is kept — an address that
// someone else made up could carry a list too.
import { useEffect, useState } from "react";

import { useI18n } from "./i18n";
import { Button, Dialog, Field, TextInput } from "./ui";

export interface Server {
  url: string;
  name: string;
}

const KEY = "pilottree.servers";
const CARRIED = "#servers=";
const MOST = 20;

/** An origin, as it is kept: `https://tree.example.com`. `null` for what is none. */
export function originOf(text: string): string | null {
  const typed = text.trim();
  if (!typed) return null;
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(typed) ? typed : `https://${typed}`);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

/** Entries as they may be kept: an origin and a short plain name, each once. */
export function tidy(entries: unknown, here: string): Server[] {
  if (!Array.isArray(entries)) return [];
  const kept: Server[] = [];
  for (const entry of entries) {
    if (kept.length >= MOST) break;
    const url = originOf(typeof entry?.url === "string" ? entry.url : "");
    if (!url || url === here || kept.some((server) => server.url === url)) continue;
    const name = typeof entry?.name === "string" ? entry.name.replace(/[\u0000-\u001f]/g, "").trim().slice(0, 60) : "";
    kept.push({ url, name: name || new URL(url).host });
  }
  return kept;
}

export function knownServers(): Server[] {
  try {
    return tidy(JSON.parse(localStorage.getItem(KEY) ?? "[]"), location.origin);
  } catch {
    return [];
  }
}

function keep(servers: Server[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify(tidy(servers, location.origin)));
  } catch {
    // A browser that keeps nothing: the list lasts as long as the page.
  }
}

/** The address that opens another server and tells it what this client knows. */
export function addressOf(target: Server, others: Server[], here: Server): string {
  const carried = [here, ...others.filter((server) => server.url !== target.url)];
  return `${target.url}/${CARRIED}${encodeURIComponent(JSON.stringify(carried))}`;
}

/** What arrived with the address and this place has not seen; the address is put right. */
function arrived(): Server[] {
  if (!location.hash.startsWith(CARRIED)) return [];
  let carried: unknown = [];
  try {
    carried = JSON.parse(decodeURIComponent(location.hash.slice(CARRIED.length)));
  } catch {
    // Not a list: nothing arrived.
  }
  history.replaceState(null, "", location.pathname + location.search);
  const known = knownServers();
  return tidy(carried, location.origin).filter((server) => !known.some((other) => other.url === server.url));
}

/** The servers this client knows, for choosing among; and adding to them. */
export function ServerSwitch({ compact }: { compact?: boolean }) {
  const { t } = useI18n();
  const [servers, setServers] = useState<Server[]>(knownServers);
  const [offered, setOffered] = useState<Server[]>([]);
  const [managing, setManaging] = useState(false);
  const [draft, setDraft] = useState({ url: "", name: "" });
  const [wrong, setWrong] = useState(false);
  useEffect(() => setOffered(arrived()), []);
  const here: Server = { url: location.origin, name: location.host };
  const save = (next: Server[]) => {
    keep(next);
    setServers(knownServers());
  };
  const add = () => {
    const url = originOf(draft.url);
    if (!url || url === here.url) {
      setWrong(true);
      return;
    }
    save([...servers.filter((server) => server.url !== url), { url, name: draft.name }]);
    setDraft({ url: "", name: "" });
    setWrong(false);
  };
  return (
    <>
      <select
        className="servers"
        aria-label={t("servers.label")}
        data-testid="servers"
        value={here.url}
        onChange={(event) => {
          const chosen = event.target.value;
          if (chosen === "…") setManaging(true);
          else {
            const target = servers.find((server) => server.url === chosen);
            if (target) location.assign(addressOf(target, servers, here));
          }
        }}
      >
        <option value={here.url}>{compact ? here.name : t("servers.here", { name: here.name })}</option>
        {servers.map((server) => (
          <option key={server.url} value={server.url}>
            {server.name}
          </option>
        ))}
        <option value="…">{t("servers.manage")}</option>
      </select>
      {offered.length > 0 && (
        <Dialog title={t("servers.offeredTitle")} onClose={() => setOffered([])}>
          <p>{t("servers.offered")}</p>
          <ul data-testid="servers-offered">
            {offered.map((server) => (
              <li key={server.url}>
                {server.name} <code>{server.url}</code>
              </li>
            ))}
          </ul>
          <p className="hint">{t("servers.offeredHint")}</p>
          <div className="actions">
            <Button onClick={() => setOffered([])}>{t("servers.decline")}</Button>
            <Button
              kind="primary"
              onClick={() => {
                save([...servers, ...offered]);
                setOffered([]);
              }}
            >
              {t("servers.accept")}
            </Button>
          </div>
        </Dialog>
      )}
      {managing && (
        <Dialog title={t("servers.title")} onClose={() => setManaging(false)}>
          <p className="hint">{t("servers.intro")}</p>
          <ul className="plain" data-testid="servers-list">
            <li>
              <strong>{here.name}</strong> <code>{here.url}</code> <span className="hint">{t("servers.thisOne")}</span>
            </li>
            {servers.map((server) => (
              <li key={server.url} className="row">
                <span>
                  <a href={addressOf(server, servers, here)}>{server.name}</a> <code>{server.url}</code>
                </span>
                <Button onClick={() => save(servers.filter((other) => other.url !== server.url))}>{t("common.remove")}</Button>
              </li>
            ))}
          </ul>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              add();
            }}
          >
            <Field label={t("servers.url")} hint={t("servers.urlHint")}>
              <TextInput value={draft.url} onChange={(url) => setDraft({ ...draft, url })} placeholder="https://tree.example.com" required />
            </Field>
            <Field label={t("servers.name")}>
              <TextInput value={draft.name} onChange={(name) => setDraft({ ...draft, name })} />
            </Field>
            {wrong && (
              <p className="error" role="alert">
                {t("servers.wrong")}
              </p>
            )}
            <div className="actions">
              <Button onClick={() => setManaging(false)}>{t("common.close")}</Button>
              <Button type="submit" kind="primary">
                {t("common.add")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}
