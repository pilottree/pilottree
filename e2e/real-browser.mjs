// The browser side of e2e/real-browser.sh: a person's browser made from
// the real image, looked at in the console, and the scripts an AI's
// tools run tried on a real page. Run by that script, in phases.
import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

import { chromium } from "playwright";

const base = process.env.BASE_URL;
const phase = process.env.PHASE;
const PASSWORD = "a long and unusual phrase";
const OUT = "out-real";
mkdirSync(OUT, { recursive: true });

function totp(secretText) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secretText.replace(/\s/g, "")) bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = digest[19] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(binary % 1_000_000).padStart(6, "0");
}

/** A code is accepted once per thirty seconds: wait for the next one. */
async function freshCode(secret) {
  await new Promise((resolve) => setTimeout(resolve, 30000 - (Date.now() % 30000) + 500));
  return totp(secret);
}

function expect(condition, message) {
  if (!condition) throw new Error(`expected: ${message}`);
  console.log(`  ok  ${message}`);
}

async function confirmIfAsked(page, secret, done) {
  const asked = page.getByRole("heading", { name: "Confirm it is you" });
  await Promise.race([asked.waitFor(), done.waitFor()]);
  if (!(await asked.isVisible())) return;
  const dialog = page.locator("dialog[open]", { has: asked });
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByLabel("Code from your authenticator app").fill(await freshCode(secret));
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await done.waitFor();
}

async function ownerPage(browser) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US", storageState: `${OUT}/owner-state.json` });
  const page = await context.newPage();
  const secret = readFileSync(`${OUT}/owner-secret.txt`, "utf8");
  return { page, secret, save: () => context.storageState({ path: `${OUT}/owner-state.json` }) };
}

/** A script of PilotTree's, as the server's source has it. */
function script(name) {
  const source = readFileSync("/act.rs", "utf8");
  const found = source.match(new RegExp(`const ${name}: &str = r#"([\\s\\S]*?)"#;`));
  if (!found) throw new Error(`the server's source has no script ${name}`);
  return found[1];
}

const browser = await chromium.launch();
try {
  if (phase === "setup") {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
    const owner = await context.newPage();
    await owner.goto(base);
    await owner.getByRole("heading", { name: "Set up PilotTree" }).waitFor();
    await owner.getByLabel("Setup code").fill(process.env.SETUP_CODE);
    await owner.getByLabel("Project name").fill("Real");
    await owner.getByLabel("Username").fill("olivia");
    await owner.getByLabel("Name", { exact: true }).fill("Olivia Owner");
    await owner.getByLabel("Password").fill(PASSWORD);
    await owner.getByRole("button", { name: "Continue" }).click();
    await owner.getByText("Scan this with your authenticator app").waitFor();
    const secret = (await owner.locator(".secret").innerText()).replace(/\s/g, "");
    await owner.getByLabel("Code from your authenticator app").fill(totp(secret));
    await owner.getByRole("button", { name: "Confirm" }).click();
    await owner.getByRole("button", { name: "I have saved them" }).click();
    writeFileSync(`${OUT}/owner-secret.txt`, secret);
    await owner.getByRole("link", { name: "Tree", exact: true }).click();
    await owner.getByRole("heading", { name: "Real" }).waitFor();
    const add = owner.locator("section.card", { hasText: "Add a node below" });
    await add.locator("select").selectOption({ label: "Server" });
    await add.getByPlaceholder("Name").fill("desk-1");
    await add.getByRole("button", { name: "Add", exact: true }).click();
    await owner.getByRole("heading", { name: "desk-1" }).waitFor();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.getByRole("button", { name: "Add an agent" }).click();
    await owner.getByRole("button", { name: "Issue a code" }).click();
    const issued = owner.getByRole("heading", { name: "Install the agent" });
    await confirmIfAsked(owner, secret, issued);
    const code = await owner.locator("dialog[open]", { has: issued }).locator(".copyable code").first().innerText();
    writeFileSync(`${OUT}/code.txt`, code);
    expect(code.startsWith("pte1."), "a server is set up, with a place for the machine that will run browsers");
    await context.storageState({ path: `${OUT}/owner-state.json` });
  } else if (phase === "show") {
    const { page: owner, secret, save } = await ownerPage(browser);
    const host = owner.getByTestId("browser-host");
    for (let attempt = 0; ; attempt += 1) {
      await owner.goto(`${base}/admin/settings`);
      await host.waitFor();
      if ((await host.locator("option", { hasText: "desk-1" }).count()) > 0) break;
      if (attempt > 40) throw new Error("desk-1 never said that it runs browsers");
      await owner.waitForTimeout(2000);
    }
    await host.selectOption({ label: "desk-1 (runs up to 1 at once)" });
    await owner.getByRole("button", { name: "Save" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("Saved."));

    await owner.goto(`${base}/browser`);
    const started = Date.now();
    await owner.getByRole("button", { name: "Make my browser" }).click();
    const frame = owner.frameLocator('[data-testid="browser-screen"]');
    // The browser's own page, signed in to by the address it was sent to,
    // and its picture arriving and moving.
    const video = frame.locator("video").first();
    await video.waitFor({ state: "attached", timeout: 180000 });
    const moving = async () => {
      const first = await video.evaluate((element) => ({ width: element.videoWidth, time: element.currentTime, ready: element.readyState }));
      await owner.waitForTimeout(1500);
      const second = await video.evaluate((element) => ({ width: element.videoWidth, time: element.currentTime, ready: element.readyState }));
      return second.width > 0 && second.ready >= 2 && second.time > first.time ? second : null;
    };
    let picture = null;
    for (let attempt = 0; attempt < 60 && !picture; attempt += 1) picture = await moving();
    expect(picture !== null, `the browser's picture arrives in the console and moves (${picture?.width} wide, ${Math.round((Date.now() - started) / 1000)} s after asking for a browser that did not exist)`);
    expect(!(await frame.locator("input[type=password]").count()), "its own sign-in was done by the address: nothing is asked of its owner");
    await owner.waitForTimeout(3000);
    await owner.screenshot({ path: `${OUT}/1-browser.png`, fullPage: true });

    console.log("a page opened in it from the console, and where it went");
    await owner.getByPlaceholder("An address to open in a new page").fill(`${base}/login?from=the-walk-through`);
    await owner.getByRole("button", { name: "Open", exact: true }).click();
    let visits = [];
    for (let attempt = 0; attempt < 40; attempt += 1) {
      visits = (await (await owner.request.get(`${base}/api/v1/browser/visits`)).json()).visits;
      if (visits.some((visit) => visit.url === `${base}/login`)) break;
      await owner.waitForTimeout(1000);
    }
    expect(visits.some((visit) => visit.url === `${base}/login`), "the page was opened in the browser through its control channel, and where it went is recorded");
    expect(!JSON.stringify(visits).includes("the-walk-through"), "without what followed the question mark");
    console.log(`       recorded: ${visits.map((visit) => visit.url).join(", ")}`);
    await owner.waitForTimeout(4000);
    await owner.screenshot({ path: `${OUT}/2-page-opened.png`, fullPage: true });
    await save();
  } else if (phase === "scripts") {
    // The same scripts, the same clicks and keys the server's tools use,
    // against the browser itself.
    const remote = await chromium.connectOverCDP(process.env.CONTROL);
    const pages = remote.contexts().flatMap((context) => context.pages());
    const page = pages.find((candidate) => candidate.url().startsWith(`${base}/login`));
    expect(Boolean(page), `the page the console opened is one of the browser's (${pages.map((candidate) => candidate.url()).join(", ")})`);
    const cdp = await page.context().newCDPSession(page);
    const evaluate = async (expression) => (await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result.value;
    const read = script("READ").replace("__MAX_ELEMENTS__", "300").replaceAll("__MAX_TEXT__", "20000");
    const reading = async () => JSON.parse(await evaluate(read));
    const locate = async (ref) => JSON.parse(await evaluate(script("LOCATE").replace("__REF__", String(ref))));
    const type = async (ref, text) => {
      const focused = await evaluate(script("FOCUS").replace("__REF__", String(ref)));
      if (focused !== true) throw new Error(`element ${ref} could not be typed into`);
      await cdp.send("Input.insertText", { text });
    };

    let seen = await reading();
    console.log(`       read: ${seen.title} — ${seen.elements.map((element) => `[${element.ref}] ${element.kind} "${element.name}"`).join(", ")}`);
    const username = seen.elements.find((element) => element.name === "Username");
    const password = seen.elements.find((element) => element.kind === "password");
    const submit = seen.elements.find((element) => element.kind === "button" && element.name === "Sign in");
    expect(seen.text.includes("Sign in") && username && password && submit, "reading a real page gives its text and numbers what can be typed into and clicked");
    await type(username.ref, "nobody");
    await type(password.ref, "not-a-real-password");
    seen = await reading();
    const typed = seen.elements.find((element) => element.name === "Username");
    const hidden = seen.elements.find((element) => element.kind === "password");
    expect(typed.value === "nobody", "what was typed into a field is there");
    expect(hidden.value === undefined && !JSON.stringify(seen).includes("not-a-real-password"), "what a password field holds is in no reading");
    const where = await locate(submit.ref);
    expect(where.name === "Sign in" && where.kind === "button" && where.x > 0 && where.y > 0, "an element is found by its number, with where it is and what it is called");
    for (const [kind, buttons] of [["mouseMoved", 0], ["mousePressed", 1], ["mouseReleased", 0]]) {
      await cdp.send("Input.dispatchMouseEvent", { type: kind, x: where.x, y: where.y, buttons, ...(kind === "mouseMoved" ? {} : { button: "left", clickCount: 1 }) });
    }
    await page.getByRole("alert").waitFor({ timeout: 20000 });
    seen = await reading();
    expect(/wrong|not right|incorrect|invalid/i.test(seen.text), `the click was a click: the form was sent, and the page says the sign-in is wrong ("${(await page.getByRole("alert").innerText()).trim()}")`);
    await remote.close();
  } else if (phase === "stop") {
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/browser`);
    await owner.getByTestId("browser-state").filter({ hasText: "Running" }).waitFor({ timeout: 30000 });
    await owner.getByRole("button", { name: "Stop", exact: true }).click();
    await owner.getByTestId("browser-state").filter({ hasText: "Stopped" }).waitFor({ timeout: 60000 });
    await owner.getByText("you stopped it").waitFor();
    expect(true, "stopped from the console");
    await owner.waitForTimeout(12000);
    await save();
  } else if (phase === "remove") {
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/browser`);
    await owner.getByRole("button", { name: "Remove", exact: true }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Remove", exact: true }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("browser-state").filter({ hasText: "Not made yet" }));
    expect(true, "removed from the console");
    await save();
  }
  console.log(`phase ${phase} passed`);
} finally {
  await browser.close();
}
