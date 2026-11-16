// Interface text. Every string a person reads comes from a locale file.
import { createContext, useContext } from "react";

import en from "./locales/en.json";
import zhTW from "./locales/zh-TW.json";

export type Locale = "en" | "zh-TW";
export const LOCALES: { id: Locale; name: string }[] = [
  { id: "en", name: "English" },
  { id: "zh-TW", name: "繁體中文" },
];

const dictionaries: Record<Locale, Record<string, string>> = { en, "zh-TW": zhTW };

export function initialLocale(): Locale {
  const stored = localStorage.getItem("pilottree.locale");
  if (stored === "en" || stored === "zh-TW") return stored;
  return navigator.language.toLowerCase().startsWith("zh") ? "zh-TW" : "en";
}

export type Translate = (key: string, params?: Record<string, string | number>) => string;

/** The text for a key; `fallback` (or the key itself) when a locale has none. */
export function translator(locale: Locale): Translate & { has: (key: string) => boolean } {
  const dictionary = dictionaries[locale];
  const t = (key: string, params?: Record<string, string | number>) => {
    const template = dictionary[key] ?? dictionaries.en[key] ?? key;
    return params ? template.replace(/\{(\w+)\}/g, (_, name: string) => String(params[name] ?? "")) : template;
  };
  return Object.assign(t, { has: (key: string) => key in dictionary });
}

export const I18n = createContext<{ locale: Locale; t: ReturnType<typeof translator>; setLocale: (l: Locale) => void }>({
  locale: "en",
  t: translator("en"),
  setLocale: () => {},
});

export const useI18n = () => useContext(I18n);

/** The text for a key of a family registered at run time (`capability.exec`), or the bare name. */
export function label(t: ReturnType<typeof translator>, family: string, name: string): string {
  const key = `${family}.${name}`;
  return t.has(key) ? t(key) : name;
}
