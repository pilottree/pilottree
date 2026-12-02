// Interface text lives in the locale files, in every language:
//  - the locales have exactly the same keys;
//  - every key the code asks for by name exists;
//  - no key is left that the code never asks for (dynamic families excepted).
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const locales = Object.fromEntries(
  readdirSync(join(root, "src/locales"))
    .filter((file) => file.endsWith(".json"))
    .map((file) => [file, JSON.parse(readFileSync(join(root, "src/locales", file), "utf8"))]),
);

// Keys built at run time, such as `event.${type}`: the prefix is what is checked.
const dynamicPrefixes = ["admin.tab.", "account.tab.", "error.", "event.", "capability.", "nodeType.", "edgeType.", "effect.", "policy.", "policyHint.", "status.", "accountStatus.", "role.", "setting.", "settingHint.", "class.", "agent.status.", "fleet.state.", "backup.lock.", "backup.kind.", "session.state.", "session.runtime.", "op.state.", "op.kind.", "op.verb.", "risk.", "deploy.state.", "turn.state.", "turn.verified.", "turn.category.", "turn.step.", "turn.verifies.", "turn.unfinished.", "turn.asked.", "turn.unfinishedHint.", "turn.file.", "suspected.", "delivery.state.", "delivery.show.", "delivery.decided.", "work.status.", "work.kind.", "memory.kind.", "memory.status.", "memory.action.", "memory.actionHint.", "memory.how.", "handover.state.", "map.kind.", "map.drift.", "map.driftNote.", "found.state.", "found.none.", "incident.state.", "alert.state.", "browser.state.", "browser.stopped.", "browser.action.", "ext.resource.", "ext.class.", "ext.state.", "ext.listed.", "batch.state.", "batch.member.", "window.day.", "group.state.", "task.state.", "task.cause.", "demo.part.", "update.state.", "update.error."];

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : /\.tsx?$/.test(name) ? [path] : [];
  });
}

const used = new Set();
for (const file of files(join(root, "src"))) {
  const source = readFileSync(file, "utf8");
  for (const match of source.matchAll(/\bt\(\s*"([^"]+)"/g)) used.add(match[1]);
}

let problems = 0;
const fail = (message) => {
  problems += 1;
  console.error(`i18n: ${message}`);
};

const names = Object.keys(locales);
const reference = new Set(Object.keys(locales[names[0]]));
for (const name of names) {
  const keys = new Set(Object.keys(locales[name]));
  for (const key of reference) if (!keys.has(key)) fail(`${name} lacks "${key}"`);
  for (const key of keys) if (!reference.has(key)) fail(`${name} has "${key}", which ${names[0]} lacks`);
  for (const [key, value] of Object.entries(locales[name])) {
    if (typeof value !== "string" || value.trim() === "") fail(`${name}: "${key}" is empty`);
  }
}
for (const key of used) if (!reference.has(key)) fail(`the code asks for "${key}", which no locale has`);
for (const key of reference) {
  if (!used.has(key) && !dynamicPrefixes.some((prefix) => key.startsWith(prefix))) {
    fail(`"${key}" is in the locales and never used`);
  }
}

if (problems > 0) process.exit(1);
console.log(`i18n: ${reference.size} keys in ${names.length} locales, ${used.size} used by name`);
