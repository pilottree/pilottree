// Project roles: groups of people, for granting to several at once.
import { useState } from "react";

import { type Subjects, del, get, post } from "../api";
import { label, useI18n } from "../i18n";
import { Button, ConfirmButton, ErrorText, Field, Loading, Select, TextInput, useAction, useLoad } from "../ui";

interface Role {
  id: string;
  key: string;
  name: string;
  built_in: boolean;
  members: { id: string; username: string; display_name: string; status: string }[];
}

export function RolesPage() {
  const { t } = useI18n();
  const roles = useLoad(() => get<{ roles: Role[] }>("/api/v1/roles"), []);
  const subjects = useLoad(() => get<Subjects>("/api/v1/subjects"), []);
  const owner = useLoad(() => get<{ project_owner: boolean }>("/api/v1/tree"), []);
  const [form, setForm] = useState({ key: "", name: "" });
  const create = useAction();
  const change = useAction();
  const [adding, setAdding] = useState<Record<string, string>>({});
  if (!roles.data || !subjects.data || !owner.data) return <Loading of={roles.error ? roles : subjects.error ? subjects : owner} />;
  const mayChange = owner.data.project_owner;

  return (
    <>
      <h1>{t("roles.title")}</h1>
      <p className="hint">{t("roles.intro")}</p>
      <ErrorText error={change.error} />
      {roles.data.roles.map((role) => {
        const candidates = subjects.data!.accounts.filter((account) => !role.members.some((member) => member.id === account.id));
        const chosen = adding[role.id] ?? candidates[0]?.id ?? "";
        return (
          <section className="card" key={role.id}>
            <h2>
              {label(t, "role", role.name)} <span className="hint">{role.key}</span>
            </h2>
            {role.members.length === 0 && <p className="muted">{t("roles.noMembers")}</p>}
            <ul className="plain">
              {role.members.map((member) => (
                <li key={member.id} className="row">
                  <span>
                    {member.display_name} <span className="hint">{member.username}</span>
                    {member.status !== "active" && <span className="badge">{label(t, "accountStatus", member.status)}</span>}
                  </span>
                  {mayChange && (
                    <ConfirmButton
                      title={t("roles.removeMember")}
                      message={t("roles.removeMemberAsk", { name: member.display_name, role: label(t, "role", role.name) })}
                      confirmLabel={t("common.remove")}
                      kind="danger"
                      action={async () => {
                        await del(`/api/v1/roles/${role.id}/members/${member.id}`);
                        roles.reload();
                      }}
                    >
                      {t("common.remove")}
                    </ConfirmButton>
                  )}
                </li>
              ))}
            </ul>
            {mayChange && candidates.length > 0 && (
              <form
                className="row"
                onSubmit={async (event) => {
                  event.preventDefault();
                  if (await change.run(() => post(`/api/v1/roles/${role.id}/members`, { account_id: chosen }))) roles.reload();
                }}
              >
                <Select
                  value={chosen}
                  onChange={(value) => setAdding({ ...adding, [role.id]: value })}
                  options={candidates.map((account) => ({ value: account.id, label: `${account.display_name} (${account.username})` }))}
                />
                <Button type="submit" disabled={change.busy}>
                  {t("roles.addMember")}
                </Button>
              </form>
            )}
            {mayChange && !role.built_in && (
              <div className="actions">
                <ConfirmButton
                  title={t("roles.delete")}
                  message={t("roles.deleteAsk", { role: role.name })}
                  confirmLabel={t("roles.delete")}
                  kind="danger"
                  action={async () => {
                    await del(`/api/v1/roles/${role.id}`);
                    roles.reload();
                  }}
                >
                  {t("roles.delete")}
                </ConfirmButton>
              </div>
            )}
          </section>
        );
      })}
      {mayChange ? (
        <section className="card">
          <h2>{t("roles.create")}</h2>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (await create.run(() => post("/api/v1/roles", form))) {
                setForm({ key: "", name: "" });
                roles.reload();
              }
            }}
          >
            <div className="grid">
              <Field label={t("roles.key")} hint={t("roles.keyHint")}>
                <TextInput value={form.key} onChange={(key) => setForm({ ...form, key })} required />
              </Field>
              <Field label={t("roles.name")}>
                <TextInput value={form.name} onChange={(name) => setForm({ ...form, name })} required />
              </Field>
            </div>
            <ErrorText error={create.error} />
            <div className="actions">
              <Button type="submit" kind="primary" disabled={create.busy}>
                {t("roles.create")}
              </Button>
            </div>
          </form>
        </section>
      ) : (
        <p className="hint">{t("roles.ownerOnly")}</p>
      )}
    </>
  );
}
