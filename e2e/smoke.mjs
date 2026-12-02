// One pass through the console in a real browser, against a real
// installation: first start, an invitation, a grant, the simulation, the
// identity confirmation, both languages, a phone-sized screen — then two
// machines with agents, an update of one, and the server restored from a
// backup on a clean host.
//
// Run by e2e/run.sh, in phases: between them the script does what a browser
// cannot (starts machines, restarts the server, restores a backup).
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

import { chromium } from "playwright";

const base = process.env.BASE_URL;
const phase = process.env.PHASE;
const PASSWORD = "a long and unusual phrase";
mkdirSync("out", { recursive: true });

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

async function enroll(page) {
  await page.getByText("Scan this with your authenticator app").waitFor();
  const secret = (await page.locator(".secret").innerText()).replace(/\s/g, "");
  expect(await page.locator("img.qr").isVisible(), "the QR code is shown");
  await page.getByLabel("Code from your authenticator app").fill(totp(secret));
  await page.getByRole("button", { name: "Confirm" }).click();
  await page.getByRole("heading", { name: "Save your recovery codes" }).waitFor();
  expect((await page.locator(".codes li").count()) === 10, "ten recovery codes are shown");
  await page.getByRole("button", { name: "I have saved them" }).click();
  return secret;
}

/** The owner's browser, as the phase before left it. */
async function ownerPage(browser) {
  expect(existsSync("out/owner-state.json"), "an earlier phase has run");
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US", storageState: "out/owner-state.json" });
  const page = await context.newPage();
  const secret = readFileSync("out/owner-secret.txt", "utf8");
  const save = () => context.storageState({ path: "out/owner-state.json" });
  return { page, secret, save };
}

/** Answers "Confirm it is you" if the server asks, after something that may need it. */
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

async function signIn(page, secret) {
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await page.getByLabel("Username").fill("olivia");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Second step" }).waitFor();
  await page.getByLabel("Code from your authenticator app").fill(await freshCode(secret));
  await page.getByRole("button", { name: "Sign in" }).click();
}

/** A member's browser, as an earlier phase left it. */
async function memberPage(browser, name) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US", storageState: `out/state-${name}.json` });
  return { page: await context.newPage(), save: () => context.storageState({ path: `out/state-${name}.json` }) };
}

/** The control of the form field labelled exactly `label` (a field's hint is part of its label too). */
function field(scope, label) {
  return scope
    .locator("label.field")
    .filter({ has: scope.page().locator(".field-label", { hasText: new RegExp(`^${label}$`) }) })
    .locator("input, textarea, select");
}

/** Waits for a line of a terminal to hold `text`. */
async function terminalShows(page, text, timeout = 60000) {
  await page.locator(".xterm-rows > div", { hasText: text }).first().waitFor({ timeout });
}

async function typeIn(page, text) {
  await page.getByTestId("terminal").click();
  await page.keyboard.type(text);
  await page.keyboard.press("Enter");
}

/** Everything a terminal shows now. */
const terminalText = (page) => page.locator(".xterm-rows").innerText();

/**
 * Opens a node from the tree, and one of its tabs. The tab is found by the
 * node's own address, so it cannot be the tab of whichever node the page
 * was showing before.
 */
async function openNode(page, name, tab) {
  const node = page.locator(".tree a").filter({ hasText: name });
  const address = await node.getAttribute("href");
  await node.click();
  await page
    .getByRole("link", { name: tab, exact: true })
    .and(page.locator(`a[href^="${address}/"]`))
    .click();
  await page.waitForURL((url) => url.pathname.startsWith(`${address}/`));
}

/** The row of an agent on Administration → Agents. */
async function agentRow(page, name) {
  await page.goto(`${base}/admin/agents`);
  const row = page.locator("tr", { has: page.getByRole("link", { name, exact: true }) });
  await row.waitFor();
  return row;
}

const browser = await chromium.launch();
// What the server refused or failed, in every browser: said when a step
// fails, since a page that shows nothing often shows it for that reason.
const refusals = [];
const newContext = browser.newContext.bind(browser);
browser.newContext = async (options) => {
  const context = await newContext(options);
  context.on("response", (response) => {
    if (response.status() < 400) return;
    const { pathname } = new URL(response.url());
    refusals.push(`${new Date().toISOString().slice(11, 19)} ${response.status()} ${response.request().method()} ${pathname}`);
  });
  context.on("requestfailed", (request) => {
    refusals.push(`${new Date().toISOString().slice(11, 19)} failed (${request.failure()?.errorText}) ${request.method()} ${new URL(request.url()).pathname}`);
  });
  return context;
};
try {
  if (phase === "1") {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
    const owner = await context.newPage();
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));
    owner.on("console", (message) => message.type() === "error" && errors.push(message.text()));

    console.log("first start");
    await owner.goto(base);
    await owner.getByRole("heading", { name: "Set up PilotTree" }).waitFor();
    await owner.screenshot({ path: "out/01-setup.png" });
    await owner.getByLabel("Setup code").fill(process.env.SETUP_CODE);
    await owner.getByLabel("Project name").fill("Demo project");
    await owner.getByLabel("Username").fill("olivia");
    await owner.getByLabel("Name", { exact: true }).fill("Olivia Owner");
    await owner.getByLabel("Password").fill(PASSWORD);
    await owner.getByRole("button", { name: "Continue" }).click();
    await owner.getByRole("heading", { name: "Set up your second step" }).waitFor();
    await owner.screenshot({ path: "out/02-enroll.png" });
    const ownerSecret = await enroll(owner);

    console.log("one's own page, then the tree");
    await owner.getByRole("heading", { name: "My page", exact: true }).waitFor();
    expect(await owner.getByText("Nothing is waiting for you.").isVisible(), "a new account lands on its own page, where nothing waits yet");
    await owner.getByRole("link", { name: "Tree", exact: true }).click();
    await owner.getByRole("heading", { name: "Demo project" }).waitFor();
    await owner.getByPlaceholder("Name").fill("team");
    await owner.getByRole("button", { name: "Add", exact: true }).click();
    await owner.getByRole("heading", { name: "team" }).waitFor();
    expect(await owner.locator(".tree").getByText("team").isVisible(), "the new node is in the tree");
    await owner.getByLabel("Environment").selectOption({ label: "Production" });
    await owner.getByRole("button", { name: "Save" }).click();
    await owner.getByText("Saved.").waitFor();
    await owner.locator(".tree .badge.production").waitFor();
    expect(true, "the node is marked as production");

    console.log("AI policy");
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByRole("button", { name: "Read only" }).click();
    await owner.getByText("An AI may read state, files and logs.").waitFor();
    expect(true, "the AI policy of the node is read only");
    // Full access on a production node asks twice, and says why.
    await owner.getByRole("button", { name: "Full", exact: true }).click();
    await owner.getByText("is a production node").waitFor();
    await owner.screenshot({ path: "out/03-full-policy-asks.png" });
    await owner.getByRole("button", { name: "Cancel" }).click();

    console.log("an invitation");
    await owner.getByRole("link", { name: "Admin", exact: true }).click();
    await owner.getByRole("link", { name: "Invitations" }).click();
    await owner.getByLabel("Member").check();
    await owner.getByRole("button", { name: "Create the invitation" }).click();
    const link = await owner.locator(".copyable code").innerText();
    expect(link.startsWith(`${base}/invite/`), "the invitation is a link on this server");

    const miaContext = await browser.newContext({ viewport: { width: 390, height: 800 }, locale: "en-US" });
    const mia = await miaContext.newPage();
    await mia.goto(link);
    await mia.getByLabel("Username").fill("mia");
    await mia.getByLabel("Name", { exact: true }).fill("Mia Member");
    await mia.getByLabel("Password").fill(PASSWORD);
    await mia.getByRole("button", { name: "Continue" }).click();
    await enroll(mia);
    await mia.getByRole("link", { name: "Tree", exact: true }).click();
    await mia.getByRole("heading", { name: "Demo project" }).waitFor();
    expect(!(await mia.getByRole("link", { name: "Admin", exact: true }).isVisible()), "a member has no administration");
    expect(!(await mia.getByRole("link", { name: "Permissions" }).isVisible()), "a member does not see the permissions of a node");
    await mia.screenshot({ path: "out/04-member-phone.png", fullPage: true });

    console.log("a grant, and what it adds up to");
    await owner.getByRole("link", { name: "Tree", exact: true }).click();
    await owner.locator(".tree").getByText("team").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByLabel("Who").selectOption({ label: "Mia Member (mia)" });
    await owner.getByLabel("Capability").selectOption({ label: "Run commands — changes" });
    await owner.getByLabel("Reason").fill("on call this week");
    await owner.getByRole("button", { name: "Add a grant" }).click();
    await owner.locator("tr", { hasText: "on call this week" }).waitFor();
    await owner.screenshot({ path: "out/05-permissions.png", fullPage: true });

    await owner.getByRole("link", { name: "Simulate" }).click();
    await owner.locator("section.card select").first().selectOption({ label: "Mia Member (mia)" });
    const exec = owner.locator("tr", { hasText: "Run commands" });
    // Not just "allow": the page shows the owner's own answer, which is
    // also "allow", until Mia's has arrived.
    await exec.filter({ hasText: "granted to Mia Member (mia) on team" }).waitFor();
    await exec.locator(".badge", { hasText: "allow" }).waitFor();
    expect(true, "the simulation names the grant that decided");
    await owner.getByRole("button", { name: "Their AI" }).click();
    await exec.locator(".badge", { hasText: "deny" }).waitFor();
    expect((await exec.innerText()).includes("AI policy “Read only” on team"), "and the AI policy that stops her AI");
    await owner.screenshot({ path: "out/06-simulate-ai.png", fullPage: true });

    await owner.getByRole("link", { name: "History" }).click();
    await owner.getByText("Grant added").waitFor();
    expect(true, "the grant is in the node's history");

    console.log("the member's own view");
    await mia.reload();
    await mia.locator(".tree").getByText("team").click();
    await mia.getByRole("link", { name: "Simulate" }).click();
    await mia.locator("tr", { hasText: "Run commands" }).locator(".badge", { hasText: "allow" }).waitFor();
    expect(true, "the member sees what she may do herself");

    console.log("the other language");
    await owner.getByLabel("Language").selectOption("zh-TW");
    await owner.getByRole("link", { name: "樹", exact: true }).waitFor();
    await owner.getByRole("link", { name: "平台管理" }).click();
    await owner.getByRole("heading", { name: "平台管理" }).waitFor();
    await owner.screenshot({ path: "out/07-admin-zh.png", fullPage: true });
    await owner.getByLabel("語言").selectOption("en");
    await owner.getByRole("link", { name: "Tree", exact: true }).waitFor();

    expect(errors.length === 0, `no error in the browser's console ${JSON.stringify(errors)}`);
    await context.storageState({ path: "out/owner-state.json" });
    writeFileSync("out/owner-secret.txt", ownerSecret);
  } else if (phase === "2") {
    // The server no longer counts the owner's identity as recently confirmed.
    expect(existsSync("out/owner-state.json"), "phase 1 has run");
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US", storageState: "out/owner-state.json" });
    const owner = await context.newPage();
    const secret = readFileSync("out/owner-secret.txt", "utf8");

    console.log("confirming identity");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("team").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByRole("button", { name: "Ask first", exact: true }).click();
    await owner.getByRole("heading", { name: "Confirm it is you" }).waitFor();
    await owner.screenshot({ path: "out/08-reauth.png" });
    const dialog = owner.locator("dialog[open]");
    await dialog.getByLabel("Password").fill("not the password");
    await dialog.getByLabel("Code from your authenticator app").fill("000000");
    await dialog.getByRole("button", { name: "Confirm" }).click();
    await dialog.getByText("The username or password is wrong.").waitFor();
    expect(true, "a wrong password is refused, and the dialog stays");
    await dialog.getByLabel("Password").fill(PASSWORD);
    await dialog.getByLabel("Code from your authenticator app").fill(await freshCode(secret));
    await dialog.getByRole("button", { name: "Confirm" }).click();
    await owner.getByText("Anything that changes something waits for a person to approve it.").waitFor();
    expect(true, "after confirming, the change that was asked for is made");

    console.log("signing out and in");
    await owner.getByRole("button", { name: "Sign out" }).click();
    await owner.getByRole("heading", { name: "Sign in" }).waitFor();
    await owner.getByLabel("Username").fill("olivia");
    await owner.getByLabel("Password").fill(PASSWORD);
    await owner.getByRole("button", { name: "Sign in" }).click();
    await owner.getByRole("heading", { name: "Second step" }).waitFor();
    await owner.getByLabel("Code from your authenticator app").fill(await freshCode(secret));
    await owner.getByRole("button", { name: "Sign in" }).click();
    // Back where she was: the address did not change by signing out.
    await owner.getByRole("heading", { name: "team" }).waitFor();
    expect(true, "signing in takes the password and then a code");
    await context.storageState({ path: "out/owner-state.json" });
  } else if (phase === "agents-add") {
    // Two machines get a place in the tree and a code to install an agent with.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    for (const machine of ["web-1", "db-1"]) {
      console.log(`a place for an agent on ${machine}`);
      await owner.locator(".tree").getByText("Demo project").click();
      const add = owner.locator("section.card", { hasText: "Add a node below" });
      await add.locator("select").selectOption({ label: "Server" });
      await add.getByPlaceholder("Name").fill(machine);
      await add.getByRole("button", { name: "Add", exact: true }).click();
      await owner.getByRole("heading", { name: machine }).waitFor();
      await owner.getByRole("link", { name: "Machine" }).click();
      await owner.getByText("No agent reports for this machine yet.").waitFor();
      await owner.getByRole("button", { name: "Add an agent" }).click();
      const issue = owner.getByRole("button", { name: "Issue a code" });
      await issue.click();
      const issued = owner.getByRole("heading", { name: "Install the agent" });
      await confirmIfAsked(owner, secret, issued);
      const dialog = owner.locator("dialog[open]", { has: issued });
      const code = await dialog.locator(".copyable code").first().innerText();
      expect(code.startsWith("pte1."), "an enrolment code is shown");
      if (machine === "db-1") {
        // This one is installed on the machine, and lets the server update it.
        await dialog.getByLabel("Let this server update the agent").check();
        const commands = await dialog.locator(".copyable code").nth(1).innerText();
        expect(commands.includes("sha256sum -c") && commands.includes("--updates auto"), "the commands check the download and carry the choice made");
        writeFileSync("out/install-db-1.sh", `${commands}\n`);
        await owner.screenshot({ path: "out/09-add-agent.png" });
      }
      writeFileSync(`out/code-${machine}.txt`, code);
      await dialog.getByRole("button", { name: "Close" }).click();
      await owner.locator(".badge", { hasText: "Waiting to be installed" }).waitFor();
    }
    await save();
  } else if (phase === "agents-online") {
    // Both machines now run an agent: they are in the tree with their live state.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    for (const machine of ["web-1", "db-1"]) {
      await owner.locator(".tree a", { hasText: machine }).locator(".dot.agent-online").waitFor({ timeout: 60000 });
    }
    expect(true, "both machines are online in the tree");
    await owner.locator(".tree").getByText("db-1").click();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.locator("h2 .badge", { hasText: "Online" }).waitFor();
    await owner.getByRole("heading", { name: "Load and disks" }).waitFor({ timeout: 60000 });
    const facts = await owner.locator("section.card").first().innerText();
    expect(facts.includes("observing only") && facts.includes("updates from this server"), "what the machine allows is shown: observing only, updates allowed");
    expect(await owner.getByText("systemctl is not on this machine").isVisible(), "a source that found nothing says why");
    await owner.getByRole("heading", { name: "Listening ports" }).waitFor();
    await owner.screenshot({ path: "out/10-machine.png", fullPage: true });
    await owner.locator(".tree").getByText("web-1").click();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.getByText("no updates from this server").waitFor();
    expect(true, "the agent in a container says it does not take updates");
    await owner.getByRole("link", { name: "History" }).click();
    await owner.getByText("An agent enrolled").waitFor();
    expect(true, "the enrolment is in the node's history");
    await save();
  } else if (phase === "agents-back") {
    // The server went away and came back; nobody did anything on the machines.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    for (const machine of ["web-1", "db-1"]) {
      await owner.locator(".tree a", { hasText: machine }).locator(".dot.agent-online").waitFor({ timeout: 90000 });
    }
    expect(true, "both agents reconnected by themselves");
    await owner.locator(".tree").getByText("db-1").click();
    await owner.getByRole("link", { name: "History" }).click();
    await owner.getByText("An agent reports it had lost the server").first().waitFor({ timeout: 30000 });
    expect(true, "and said afterwards that they had lost the server");
    await save();
  } else if (phase === "agents-update") {
    // The server now holds a newer agent program.
    const { page: owner, secret, save } = await ownerPage(browser);
    let row = await agentRow(owner, "db-1");
    await row.getByText(`${process.env.NEWER} available`).waitFor({ timeout: 60000 });
    const other = await agentRow(owner, "web-1");
    await other.getByText("The machine does not accept updates from this server.").waitFor();
    expect(true, "the administration shows who is behind and who does not take updates");
    await owner.getByRole("button", { name: "Update agents" }).click();
    const sure = owner.locator("dialog[open]");
    await sure.getByRole("button", { name: "Update agents" }).click();
    row = owner.locator("tr", { has: owner.getByRole("link", { name: "db-1", exact: true }) });
    await confirmIfAsked(owner, secret, row.getByText(/updating|checking it stays up|up to date/).first());
    await owner.screenshot({ path: "out/11-updating.png", fullPage: true });
    // It fetches the program, checks it, replaces itself and comes back.
    await row.getByText(/up to date|failed/).first().waitFor({ timeout: 180000 });
    expect(!(await row.innerText()).includes("failed"), `the update went through (${(await row.innerText()).replace(/\s+/g, " ")})`);
    expect((await row.innerText()).includes(process.env.NEWER), `db-1 runs ${process.env.NEWER}`);
    expect((await (await agentRow(owner, "web-1")).innerText()).includes(process.env.OLDER), "web-1 was left alone");
    await save();
  } else if (phase === "agents-bad-update") {
    // The server holds a still newer program — one that does not work.
    const { page: owner, secret, save } = await ownerPage(browser);
    // db-1's row still says how the update before this one ended: that the
    // server holds another program now is what the server itself says.
    for (let tries = 0; ; tries += 1) {
      const held = await (await owner.request.get(`${base}/agent/v1/programs`)).json();
      if (held.programs.some((program) => program.version === process.env.BROKEN)) break;
      expect(tries < 60, "the server holds the newer program");
      await owner.waitForTimeout(1000);
    }
    let row = await agentRow(owner, "db-1");
    await owner.getByRole("button", { name: "Update agents" }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Update agents" }).click();
    row = owner.locator("tr", { has: owner.getByRole("link", { name: "db-1", exact: true }) });
    await confirmIfAsked(owner, secret, row.getByText(/updating|failed its own check/).first());
    await row.getByText("failed its own check").waitFor({ timeout: 180000 });
    const text = await row.innerText();
    expect(text.includes("failed its own check"), "the agent says why it did not take the program");
    expect(text.includes("Online") && text.includes(process.env.NEWER), "and carries on with the version it had");
    await owner.screenshot({ path: "out/12-update-failed.png", fullPage: true });
    await save();
  } else if (phase === "agents-unsigned-update") {
    // The server holds a newer program that only the server signed: what
    // whoever took the server over could offer.
    const { page: owner, secret, save } = await ownerPage(browser);
    let row = await agentRow(owner, "db-1");
    await row.getByText(`${process.env.UNSIGNED} available`).waitFor({ timeout: 60000 });
    await owner.getByRole("button", { name: "Update agents" }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Update agents" }).click();
    row = owner.locator("tr", { has: owner.getByRole("link", { name: "db-1", exact: true }) });
    await confirmIfAsked(owner, secret, row.locator(".badge", { hasText: /updating|failed/ }).first());
    await row.locator(".badge", { hasText: "failed" }).waitFor({ timeout: 120000 });
    const text = await row.innerText();
    expect(text.includes("not signed by a key this machine trusts"), "an agent from a release refuses a program its release's key did not sign, and says so");
    expect(text.includes("Online") && text.includes(process.env.NEWER), "and carries on with the version it had");
    await owner.screenshot({ path: "out/12-update-unsigned.png", fullPage: true });
    await save();
  } else if (phase === "demo") {
    // A demonstration: no sign-in, made-up people, a stand-in machine.
    const demo = process.env.BASE_DEMO;
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
    const page = await context.newPage();
    await page.goto(demo);
    await page.getByRole("heading", { name: "A demonstration" }).waitFor({ timeout: 60000 });
    await page.getByTestId("demo-warning").waitFor();
    expect(true, "a demonstration says what it is, and that anyone who reaches it can be anyone in it");
    // No password opens it: nobody was told one.
    const refused = await page.request.post(`${demo}/api/v1/auth/login`, { data: { username: "ada", password: "a long and unusual phrase" } });
    expect(refused.status() === 401, "its people cannot be signed in to with a password");
    // The story is told once the stand-in machine is there: a few minutes at most.
    await page.getByTestId("demo-progress").getByText("Something waits for a decision").waitFor({ timeout: 300000 });
    expect((await page.getByTestId("demo-people").locator("li").count()) === 3, "three people to be");
    await page.screenshot({ path: "out/40-demo-choose.png", fullPage: true });

    // The owner: what waits for a decision is on her home page.
    await page.getByRole("button", { name: "Be Ada" }).click();
    await page.getByTestId("demo-banner").getByText("You are Ada Park").waitFor();
    expect(true, "one click, and the console is the owner's — and says on every page that it is a demonstration");
    await page.getByRole("link", { name: /^Approvals \(1\)/ }).waitFor({ timeout: 60000 });
    await page.screenshot({ path: "out/41-demo-home.png" });
    await page.getByRole("link", { name: /^Approvals/ }).click();
    const waiting = page.getByTestId("request").first();
    await waiting.getByRole("button", { name: "Approve once" }).waitFor({ timeout: 30000 });
    const asked = await waiting.innerText();
    expect(asked.includes("Why was checkout slow?") && asked.includes("tail"), "the AI's request waits with the session it came from and what it wants to run");
    await waiting.getByRole("button", { name: "Approve once" }).click();
    await page.getByRole("link", { name: /^Approvals$/ }).waitFor({ timeout: 60000 });
    expect(true, "the owner approves what the developer's AI asked for on staging");

    // What an AI may do where is said on a node, as in any installation.
    await page.goto(`${demo}/tree`);
    await page.locator(".tree").getByText("shop (staging)").click();
    await page.getByRole("link", { name: "Permissions" }).click();
    // (She has only just chosen who to be, which counts as having said so.)
    await page.getByRole("button", { name: "Read only" }).click();
    await page.getByText("An AI may read state, files and logs.").waitFor({ timeout: 30000 });
    expect(true, "what an AI may do on staging is the owner's to change, and she changes it");

    // The developer: his sessions, and a terminal that says what the stand-in understands.
    await page.getByRole("button", { name: "Be someone else" }).click();
    await page.getByRole("heading", { name: "A demonstration" }).waitFor();
    await page.getByRole("button", { name: "Be Ben" }).click();
    await page.getByTestId("demo-banner").getByText("You are Ben Okafor").waitFor();
    const mine = await (await page.request.get(`${demo}/api/v1/sessions`)).json();
    const hours = mine.sessions.find((session) => session.mine && session.name === "Open on Sundays");
    expect(Boolean(hours), "the developer has the session the story started");
    await page.goto(`${demo}/session/${hours.id}`);
    await page.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 60000 });
    await terminalShows(page, "stand-in runtime");
    await typeIn(page, "help");
    await terminalShows(page, "this stands in for an AI");
    await typeIn(page, "write notes.txt seen by a visitor && run cat notes.txt");
    await terminalShows(page, "seen by a visitor");
    expect(true, "the developer's session has a terminal, the stand-in says what it understands, and does it");
    await page.goto(`${demo}/timeline`);
    await page.getByText("Open on Sundays").first().waitFor({ timeout: 30000 });
    await page.screenshot({ path: "out/42-demo-timeline.png", fullPage: true });
    expect(true, "the turns the story told are on the timeline");
    await context.close();
  } else if (phase === "sessions-add") {
    // A machine that will host sessions, a repository to work on, what its
    // sessions are given, a secret — and four colleagues.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    console.log("a place for an agent on dev-1, which will host sessions");
    await owner.locator(".tree").getByText("Demo project").click();
    let add = owner.locator("section.card", { hasText: "Add a node below" });
    await add.locator("select").selectOption({ label: "Server" });
    await add.getByPlaceholder("Name").fill("dev-1");
    await add.getByRole("button", { name: "Add", exact: true }).click();
    await owner.getByRole("heading", { name: "dev-1" }).waitFor();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.getByRole("button", { name: "Add an agent" }).click();
    await owner.getByRole("button", { name: "Issue a code" }).click();
    const issued = owner.getByRole("heading", { name: "Install the agent" });
    await confirmIfAsked(owner, secret, issued);
    const dialog = owner.locator("dialog[open]", { has: issued });
    await dialog.getByLabel(/People's sessions run on this machine/).check();
    await dialog.getByLabel(/Operations are done on this machine/).check();
    const commands = await dialog.locator(".copyable code").nth(1).innerText();
    expect(commands.includes("--sessions") && commands.includes("--exec") && commands.includes("sha256sum -c"),
      "the commands install the agent to host sessions and to take operations");
    writeFileSync("out/install-dev-1.sh", `${commands}\n`);
    await owner.screenshot({ path: "out/15-add-session-machine.png" });
    await dialog.getByRole("button", { name: "Close" }).click();

    console.log("a repository, and what its sessions are given");
    await owner.locator(".tree").getByText("Demo project").click();
    add = owner.locator("section.card", { hasText: "Add a node below" });
    await add.locator("select").selectOption({ label: "Repository" });
    await add.getByPlaceholder("Name").fill("app");
    await add.getByRole("button", { name: "Add", exact: true }).click();
    await owner.getByRole("heading", { name: "app" }).waitFor();
    await owner.getByRole("link", { name: "Sessions", exact: true }).click();
    await owner.getByText("Nothing is defined: a session starts in an empty directory.").waitFor();
    await owner.getByRole("button", { name: "Define", exact: true }).click();
    const setup = owner.locator("dialog[open]");
    await field(setup, "Repository").fill("file:///srv/git/app.git");
    await field(setup, "Run first").fill("echo ready > .prepared");
    await field(setup, "Variables").fill("APP_ENV=development");
    await setup.getByLabel(/Give each session a development database/).check();
    await setup.getByRole("button", { name: "Save" }).click();
    await owner.getByText("Each session gets a development database of its own.").waitFor();
    expect(true, "what sessions about the repository are given is defined on its node");

    console.log("a secret: where it is kept, not what it is");
    await owner.getByRole("link", { name: "Secrets", exact: true }).click();
    await owner.getByRole("button", { name: "Add a secret" }).click();
    const secretDialog = owner.locator("dialog[open]");
    await field(secretDialog, "Name").fill("STRIPE_KEY");
    await field(secretDialog, "Where").fill("app.enc.yaml#STRIPE_KEY");
    await secretDialog.getByRole("button", { name: "Add", exact: true }).click();
    const row = owner.locator("tr", { hasText: "STRIPE_KEY" });
    await confirmIfAsked(owner, secret, row);
    expect((await row.innerText()).includes("app.enc.yaml#STRIPE_KEY"), "the secret's place is recorded");

    console.log("members may have sessions, and use the secret");
    await owner.locator(".tree").getByText("Demo project").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    for (const [capability, reason] of [
      ["Have sessions of one's own — changes", "everyone works here"],
      ["Have secrets given to own sessions — changes", "development secrets"],
    ]) {
      await owner.getByLabel("Who").selectOption({ label: "Member" });
      await owner.getByLabel("Capability").selectOption({ label: capability });
      await owner.getByLabel("Reason").fill(reason);
      await owner.getByRole("button", { name: "Add a grant" }).click();
      await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: reason }));
    }
    expect(true, "the member role is allowed sessions and the use of secrets, on the whole project");

    console.log("four colleagues");
    for (const name of ["ned", "oto", "pam", "quin"]) {
      await owner.goto(`${base}/admin/invites`);
      await owner.getByLabel("Member").check();
      await owner.getByRole("button", { name: "Create the invitation" }).click();
      const link = await owner.locator(".copyable code").innerText();
      const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
      const page = await context.newPage();
      await page.goto(link);
      await page.getByLabel("Username").fill(name);
      await page.getByLabel("Name", { exact: true }).fill(`${name[0].toUpperCase()}${name.slice(1)} Member`);
      await page.getByLabel("Password").fill(PASSWORD);
      await page.getByRole("button", { name: "Continue" }).click();
      await enroll(page);
      await page.getByRole("heading", { name: "My page", exact: true }).waitFor();
      await context.storageState({ path: `out/state-${name}.json` });
      await context.close();
    }
    await save();
  } else if (phase === "sessions-run") {
    // Five people, one machine: each starts a session and works in it.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree a", { hasText: "dev-1" }).locator(".dot.agent-online").waitFor({ timeout: 90000 });
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.getByText("Hosted, each account as a Linux user of its own.").waitFor({ timeout: 60000 });
    expect(true, "the machine says it hosts sessions, each account as its own Linux user");
    await owner.screenshot({ path: "out/16-session-machine.png", fullPage: true });

    const people = [{ name: "olivia", page: owner, save }];
    for (const name of ["ned", "oto", "pam", "quin"]) people.push({ name, ...(await memberPage(browser, name)) });
    const ids = {};
    const ports = [];
    for (const { name, page } of people) {
      console.log(`${name} starts a session`);
      await page.goto(`${base}/tree`);
      await openNode(page, /app$/, "Sessions");
      await page.getByRole("button", { name: "New session" }).click();
      const dialog = page.locator("dialog[open]");
      await field(dialog, "Name").fill(`${name}'s work`);
      await field(dialog, "AI runtime").selectOption({ label: "Stand-in runtime (no AI)" });
      const given = await dialog.innerText();
      if (name === "ned") {
        expect(given.includes("file:///srv/git/app.git") && given.includes("your own Linux user") && given.includes("STRIPE_KEY") && given.includes("development database"),
          "the dialog says what the session will be given: a branch of the repository, its own user, a database, the secret");
        await page.screenshot({ path: "out/17-new-session.png" });
      }
      await dialog.getByRole("button", { name: "Start" }).click();
      await page.waitForURL(/\/session\//, { timeout: 30000 });
      ids[name] = page.url().split("/session/")[1];
      await terminalShows(page, "stand-in runtime", 120000);
      await page.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 30000 });
      await typeIn(page, "env USER");
      await terminalShows(page, `USER=pt-${name}`);
      await typeIn(page, "env PORT");
      await terminalShows(page, "PORT=4");
      const port = (await terminalText(page)).match(/PORT=(\d+)/)[1];
      ports.push(port);
      await typeIn(page, "env APP_ENV");
      await terminalShows(page, "APP_ENV=development");
      await typeIn(page, "env PGDATABASE");
      await terminalShows(page, "PGDATABASE=pt_s_");
      // The secret reached the runtime; the screen does not show it.
      await typeIn(page, "env STRIPE_KEY");
      await terminalShows(page, "STRIPE_KEY=********");
      expect(!(await terminalText(page)).includes("sk_test_"), `${name} runs as pt-${name}, on port ${port}, with a database — and the secret is not on the screen`);
    }
    expect(new Set(ports).size === 5, `five sessions, five sets of ports: ${ports.join(", ")}`);
    writeFileSync("out/sessions.json", JSON.stringify(ids));

    console.log("all five at once");
    for (const { name, page } of people) await typeIn(page, `this is ${name} speaking`);
    for (const { name, page } of people) {
      await terminalShows(page, `you said: this is ${name} speaking`);
      const text = await terminalText(page);
      const others = people.filter((other) => other.name !== name && text.includes(`this is ${other.name} speaking`));
      expect(others.length === 0, `${name}'s terminal shows ${name}'s session and nobody else's`);
    }
    await people[1].page.screenshot({ path: "out/18-session.png", fullPage: true });

    console.log("watching, and one's own page");
    const ned = people[1].page;
    // The project's owner may watch; she cannot type into someone else's.
    await owner.goto(`${base}/session/${ids.ned}`);
    await owner.getByText("You are watching. Nothing you type reaches the session.").waitFor({ timeout: 30000 });
    await terminalShows(owner, "you said: this is ned speaking");
    await typeIn(owner, "typed by olivia");
    await typeIn(ned, "ned again");
    await terminalShows(owner, "you said: ned again");
    expect(!(await terminalText(ned)).includes("olivia") && !(await terminalText(owner)).includes("typed by olivia"),
      "the owner of the project sees ned's session and can type nothing into it");
    await owner.screenshot({ path: "out/19-watching.png", fullPage: true });
    // A member who was not given that capability cannot even look.
    const oto = people[2].page;
    await oto.goto(`${base}/session/${ids.ned}`);
    await oto.getByText("You may not open this session's terminal.").waitFor({ timeout: 30000 });
    expect(true, "a colleague without the capability to watch gets no terminal");
    await ned.goto(base);
    await ned.locator("section.card", { hasText: "Sessions waiting for me" }).getByRole("link", { name: "ned's work" }).waitFor({ timeout: 30000 });
    expect(true, "ned's own page lists the session that waits for him");
    await ned.screenshot({ path: "out/20-home.png", fullPage: true });
    for (const person of people) await person.save();
  } else if (phase === "sessions-back") {
    // The machine was restarted. Nobody did anything in the console.
    const { page: owner, save } = await ownerPage(browser);
    const ids = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree a", { hasText: "dev-1" }).locator(".dot.agent-online").waitFor({ timeout: 120000 });
    for (const name of ["olivia", "ned", "oto", "pam", "quin"]) {
      const { page, save: keep } = name === "olivia" ? { page: owner, save } : await memberPage(browser, name);
      await page.goto(`${base}/session/${ids[name]}`);
      await page.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 120000 });
      await terminalShows(page, "resumed with", 60000);
      await terminalShows(page, `you: this is ${name} speaking`);
      await typeIn(page, "env USER");
      await terminalShows(page, `USER=pt-${name}`);
      expect(true, `${name}'s session is back, with its conversation, as pt-${name}`);
      await keep();
    }
    await owner.screenshot({ path: "out/21-session-back.png", fullPage: true });

    console.log("stopping, archiving, removing");
    const { page: ned } = await memberPage(browser, "ned");
    await ned.goto(`${base}/session/${ids.ned}`);
    await ned.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 60000 });
    await ned.getByRole("button", { name: "Stop", exact: true }).click();
    await ned.locator("dialog[open]").getByRole("button", { name: "Stop", exact: true }).click();
    await ned.locator("h1 .badge", { hasText: "stopped" }).waitFor({ timeout: 30000 });
    await ned.getByText("This session is stopped. Start it to open its terminal.").waitFor();
    expect(true, "a stopped session has no terminal, and says how to get one");
    await ned.getByRole("button", { name: "Archive", exact: true }).click();
    await ned.locator("dialog[open]").getByRole("button", { name: "Archive", exact: true }).click();
    await ned.locator("h1 .badge", { hasText: "archived" }).waitFor({ timeout: 30000 });
    await ned.getByRole("button", { name: "Remove files" }).click();
    ned.once("dialog", (asked) => asked.accept());
    await ned.locator("dialog[open]").getByRole("button", { name: "Remove files" }).click();
    await ned.getByRole("link", { name: "Back to my page" }).waitFor({ timeout: 60000 });
    expect(true, "an archived session's files are removed, and the session with them");
    await save();
  } else if (phase === "operations") {
    // What is done on a machine through PilotTree: by a person, and by the
    // AI of a session — which waits for a person where the node says so.
    const { page: owner, secret, save } = await ownerPage(browser);
    const ids = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("a person runs a command on dev-1");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree a", { hasText: "dev-1" }).locator(".dot.agent-online").waitFor({ timeout: 120000 });
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Operations", exact: true }).click();
    await owner.getByText("Its own configuration allows:").waitFor({ timeout: 60000 });
    const ask = owner.locator("section.card", { hasText: "Do something on it" });
    const runCommand = async (lines, purpose) => {
      await ask.getByTestId("command").fill(lines.join("\n"));
      await field(ask, "What it is for").fill(purpose);
      await ask.getByRole("button", { name: "Run", exact: true }).click();
    };
    await runCommand(["sh", "-c", 'echo "hello from $(hostname)"'], "see that it works");
    const first = owner.getByTestId("operation").first();
    await first.locator(".badge", { hasText: "done" }).waitFor({ timeout: 60000 });
    await first.getByRole("link").click();
    await owner.locator("pre.output", { hasText: "hello from dev-1" }).waitFor({ timeout: 30000 });
    expect(true, "a command asked for in the console ran on the machine, and what it printed is kept");
    await owner.screenshot({ path: "out/22-operation.png", fullPage: true });

    console.log("what the machine's own configuration does not allow, the machine refuses");
    await owner.goBack();
    await runCommand(["cat", "/etc/hostname"], "a program the machine does not list");
    const refused = owner.getByTestId("operation").first();
    await refused.locator(".badge", { hasText: "refused" }).waitFor({ timeout: 60000 });
    await refused.getByRole("link").click();
    await owner.getByText("is not among the programs this machine's configuration lists").waitFor({ timeout: 30000 });
    expect(true, "the project's owner is allowed by the server; the machine says no, and that is on record");
    await owner.screenshot({ path: "out/23-refused-by-machine.png", fullPage: true });

    console.log("members may run commands on dev-1; an AI asks first there");
    await owner.goBack();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByLabel("Who").selectOption({ label: "Member" });
    await owner.getByLabel("Capability").selectOption({ label: "Run commands — changes" });
    await owner.getByLabel("Reason").fill("the team operates dev-1");
    await owner.getByRole("button", { name: "Add a grant" }).click();
    await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: "the team operates dev-1" }));
    await owner.getByRole("button", { name: "Ask first", exact: true }).click();
    await owner.getByText("waits for a person to approve it").waitFor();

    const { page: oto, save: keepOto } = await memberPage(browser, "oto");
    await oto.goto(`${base}/session/${ids.oto}`);
    await oto.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 120000 });
    // (Typing waits until the terminal shows what the session already holds.)
    await terminalShows(oto, "USER=pt-oto");
    const call = (argv, reason) => `mcp server_exec {"node":"dev-1","argv":${JSON.stringify(argv)},"reason":"${reason}"}`;
    await typeIn(oto, "mcp list");
    await terminalShows(oto, "server_exec");
    // (The machine is told of a changed policy within a few seconds.)
    await oto.waitForTimeout(8000);
    // A tool of the runtime's own, on a machine where an AI asks first:
    // the person at the terminal is asked.
    await typeIn(oto, "tool Bash");
    await terminalShows(oto, "ASK: PilotTree: by the AI policy of this machine");
    await oto.locator("h1 .badge", { hasText: "waiting for approval" }).waitFor({ timeout: 30000 });
    await typeIn(oto, "y");
    await terminalShows(oto, "used Bash (you allowed it)");
    expect(true, "the AI in oto's session asks oto before it runs a command on a machine where an AI asks first");

    console.log("the AI's command stops and waits for a person");
    await typeIn(oto, call(["sh", "-c", "echo said by the AI in the session; rm -rf /tmp/pt-walk-through-nothing"], "show the queue"));
    await owner.getByRole("link", { name: "Approvals (1)" }).click({ timeout: 60000 });
    const request = owner.getByTestId("request").first();
    await request.getByText("show the queue").waitFor();
    const asked = await request.innerText();
    expect(asked.includes("oto's AI") && asked.includes("echo said by the AI in the session") && asked.includes("runs a shell") && asked.includes("an AI asks a person first"),
      "the request says who asks, exactly what, what for, what to look at twice, and why it waits");
    expect(asked.includes("removes files") && !asked.includes("runs what it downloads"), "and points at what in the command's own text deserves a second look: it removes files");
    expect(!(await terminalText(oto)).includes("exit code"), "nothing has run while it waits");
    await owner.screenshot({ path: "out/24-approval.png", fullPage: true });
    // The same queue on a phone: approving is what a phone is for.
    const phone = await browser.newContext({ viewport: { width: 390, height: 780 }, locale: "en-US", storageState: "out/owner-state.json" });
    const small = await phone.newPage();
    await small.goto(`${base}/approvals`);
    await small.getByTestId("request").first().getByRole("button", { name: "Approve once" }).waitFor({ timeout: 30000 });
    const overflow = await small.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow <= 2, "the queue fits a phone's screen");
    await small.screenshot({ path: "out/25-approval-phone.png", fullPage: true });
    await small.getByTestId("request").first().getByRole("button", { name: "Approve once" }).click();
    await terminalShows(oto, "tool result: exit code 0");
    await terminalShows(oto, "said by the AI in the session");
    expect(true, "approved from the phone, it ran, and the AI got its answer");
    await phone.close();

    console.log("where the policy is full, it goes straight ahead");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByRole("button", { name: "Full", exact: true }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Yes, allow it" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("An AI may do what its owner may do, directly."));
    await typeIn(oto, call(["echo", "straight-ahead"], "no need to ask here"));
    await terminalShows(oto, "straight-ahead");
    await owner.goto(`${base}/approvals`);
    await owner.getByText("Nothing is waiting for your decision.").waitFor();
    expect(true, "on a node whose policy is full the AI's command ran at once, and nobody was asked");

    console.log("the emergency stop");
    await typeIn(oto, call(["sleep", "100"], "something long"));
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Operations", exact: true }).click();
    await owner.getByTestId("operation").first().locator(".badge", { hasText: "running" }).waitFor({ timeout: 60000 });
    const pulled = Date.now();
    await owner.getByRole("button", { name: "Stop all AI" }).click();
    const stop = owner.locator("dialog[open]");
    await field(stop, "Why \\(optional\\)").fill("the walk-through pulls the cord");
    await stop.getByRole("button", { name: "Stop now" }).click();
    await owner.getByTestId("stopbar").waitFor();
    await owner.getByTestId("operation").first().locator(".badge", { hasText: "stopped" }).waitFor({ timeout: 20000 });
    const took = Date.now() - pulled;
    expect(took < 15000, `what the AI had running was stopped ${Math.round(took / 100) / 10} s after the stop was set`);
    await terminalShows(oto, "It was stopped: an emergency stop was set.");
    await typeIn(oto, call(["echo", "after the stop"], "try again"));
    await terminalShows(oto, "an emergency stop is in force");
    await typeIn(oto, "tool Read");
    await terminalShows(oto, "DENIED: PilotTree: an emergency stop is in force (the walk-through pulls the cord)");
    expect(true, "while the stop is in force the AI gets nothing done: not through PilotTree, not with its own tools");
    await owner.screenshot({ path: "out/26-stopped.png", fullPage: true });
    // A person goes on working.
    await runCommand(["echo", "people still work"], "during the stop");
    await owner.getByTestId("operation").first().locator(".badge", { hasText: "done" }).waitFor({ timeout: 60000 });
    expect(true, "a person's command is done as ever");
    // Lifted by whoever manages the project.
    await owner.locator(".tree").getByText("Demo project").click();
    await owner.getByRole("link", { name: "Operations", exact: true }).click();
    await owner.getByRole("button", { name: "Lift the stop" }).click();
    await confirmIfAsked(owner, secret, owner.getByRole("button", { name: "Stop AI here" }));
    await owner.getByTestId("stopbar").waitFor({ state: "detached", timeout: 20000 });
    await typeIn(oto, "tool Glob");
    await terminalShows(oto, "used Glob");
    await typeIn(oto, call(["echo", "back-at-work"], "after the stop"));
    await terminalShows(oto, "back-at-work");
    expect(true, "the stop is lifted and the AI works again");
    expect(errors.length === 0, `no errors in the browser: ${errors.join("; ")}`);
    await keepOto();
    await save();
  } else if (phase === "operations-local-stop") {
    // Someone on the machine ran `pt-agent halt`. The server was not asked.
    const { page: owner, save } = await ownerPage(browser);
    const ids = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    await owner.goto(`${base}/tree`);
    await owner.getByTestId("stopbar").getByText("Every AI on dev-1 was stopped from the machine itself.").waitFor({ timeout: 60000 });
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Machine" }).click();
    await owner.getByTestId("local-halt").getByText("unplugged by hand").waitFor({ timeout: 30000 });
    expect(true, "a stop set on the machine itself shows in the console, with its reason");
    await owner.screenshot({ path: "out/27-machine-stopped.png", fullPage: true });
    const { page: oto, save: keepOto } = await memberPage(browser, "oto");
    await oto.goto(`${base}/session/${ids.oto}`);
    await oto.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 60000 });
    await terminalShows(oto, "back-at-work");
    await typeIn(oto, "tool Bash");
    await terminalShows(oto, "DENIED: PilotTree: an emergency stop is set on this machine");
    await typeIn(oto, 'mcp server_exec {"node":"dev-1","argv":["echo","x"],"reason":"while stopped"}');
    await terminalShows(oto, "an emergency stop is set on the machine dev-1 itself");
    expect(true, "the AI on that machine is stopped, whatever the server would have allowed");
    await keepOto();
    await save();
  } else if (phase === "deploy") {
    // A service on dev-1, its own deployment commands, a version that goes
    // live and one that does not.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    await owner.getByTestId("stopbar").waitFor({ state: "detached", timeout: 60000 });
    expect(true, "the machine's stop was lifted on the machine, and the console no longer shows one");
    await owner.locator(".tree").getByText("dev-1").click();
    const add = owner.locator("section.card", { hasText: "Add a node below" });
    await add.locator("select").selectOption({ label: "Service" });
    await add.getByPlaceholder("Name").fill("shop");
    await add.getByRole("button", { name: "Add", exact: true }).click();
    await owner.getByRole("heading", { name: "shop" }).waitFor();

    console.log("which service the node is, its restart and its log");
    await owner.getByRole("link", { name: "Operations", exact: true }).click();
    const doing = owner.locator("section.card", { hasText: "Do something on it" });
    await doing.getByText("Which service this node is on its machine").click();
    await field(doing, "Looked after by").selectOption("systemd");
    await field(doing, "Its name there").fill("shop.service");
    await doing.getByRole("button", { name: "Save" }).click();
    await field(doing, "What").selectOption({ label: "Start, stop or restart the service" });
    await field(doing, "What it is for").fill("see that it comes back");
    await doing.getByRole("button", { name: "Run", exact: true }).click();
    const restart = owner.getByTestId("operation").first();
    await restart.getByText("restart shop.service").waitFor({ timeout: 30000 });
    await restart.locator(".badge", { hasText: "done · 0" }).waitFor({ timeout: 60000 });
    expect(true, "the service the node stands for was restarted through systemd");
    await field(doing, "What").selectOption({ label: "Read the service's log" });
    await doing.getByRole("button", { name: "Run", exact: true }).click();
    const logs = owner.getByTestId("operation").first();
    await logs.getByText("lines of shop.service").waitFor({ timeout: 30000 });
    await logs.locator(".badge", { hasText: "done" }).waitFor({ timeout: 60000 });
    await logs.getByRole("link").click();
    await owner.locator("pre.output", { hasText: "the shop is open" }).waitFor({ timeout: 30000 });
    expect(true, "its log was read from the machine's journal");
    await owner.goBack();

    await owner.getByRole("link", { name: "Deploy", exact: true }).click();
    await owner.getByText("Nobody has said how this node is deployed.").waitFor();
    await owner.getByRole("button", { name: "Say how it is deployed" }).click();
    const editor = owner.locator("dialog[open]");
    const write = 'echo "$PILOTTREE_VERSION" > /srv/app/live';
    await editor.getByTestId("deploy-command").fill(["sh", "-c", write].join("\n"));
    await editor.getByTestId("health-command").fill(["sh", "-c", 'test "$(cat /srv/app/live)" != bad'].join("\n"));
    await editor.getByTestId("rollback-command").fill(["sh", "-c", write].join("\n"));
    await editor.getByRole("button", { name: "Save" }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("live-version"));
    expect((await owner.getByTestId("live-version").innerText()).includes("nothing deployed"), "the node says how it is deployed, and that nothing is live yet");

    console.log("a version goes live");
    const deployForm = owner.locator("section.card", { hasText: "Live now:" });
    await field(deployForm, "Version").fill("1.0");
    await deployForm.getByRole("button", { name: "Deploy", exact: true }).click();
    await owner.getByTestId("deployment").first().locator(".badge", { hasText: "live" }).first().waitFor({ timeout: 90000 });
    await owner.getByTestId("live-version").getByText("1.0").waitFor();
    expect(true, "version 1.0 was deployed with the node's own commands, checked, and is live");

    console.log("a version that does not pass its check is put back");
    await field(deployForm, "Version").fill("bad");
    await deployForm.getByRole("button", { name: "Deploy", exact: true }).click();
    await owner.getByTestId("deployment").first().locator(".badge", { hasText: "failed, put back" }).waitFor({ timeout: 180000 });
    await owner.getByTestId("live-version").getByText("1.0").waitFor();
    expect((await owner.getByTestId("deployment").first().innerText()).includes("1.0 was put back"), "the failed version was rolled back, and 1.0 is still what is live");
    await owner.screenshot({ path: "out/28-deploy.png", fullPage: true });
    await save();
  } else if (phase === "timeline") {
    // What a session's conversation did, turn by turn; one turn undone; its
    // work delivered — checked, approved by someone else, merged; what it
    // serves looked at; and a work item that gathers it.
    const { page: owner, secret, save } = await ownerPage(browser);
    const ids = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("on the repository an AI changes files without asking each time; how its deliveries are checked");
    await owner.goto(`${base}/tree`);
    await openNode(owner, /app$/, "Permissions");
    await owner.getByRole("button", { name: "Full", exact: true }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Yes, allow it" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("An AI may do what its owner may do, directly."));
    await owner.getByRole("link", { name: "Delivery", exact: true }).click();
    await owner.getByText("Nothing is defined").waitFor();
    await owner.getByRole("button", { name: "Define", exact: true }).click();
    const editor = owner.locator("dialog[open]");
    await editor.getByTestId("delivery-checks").fill("readme: test -f README.md\nnotes: test -s notes.txt");
    await editor.getByLabel("Every check must pass before a delivery can be approved").check();
    await editor.getByRole("button", { name: "Save" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("Every check must pass before it can be approved."));
    expect(true, "the repository says how deliveries are checked: two commands, both of which must pass");

    console.log("a turn: an instruction, what the AI did, the commit of what it changed");
    const { page: oto, save: keepOto } = await memberPage(browser, "oto");
    oto.on("pageerror", (error) => errors.push(String(error)));
    const session = `${base}/session/${ids.oto}`;
    await oto.goto(session);
    await oto.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 120000 });
    // (Typing waits until the terminal shows the runtime's prompt.)
    await terminalShows(oto, ">");
    // (The machine is told of a changed policy within a few seconds.)
    await oto.waitForTimeout(8000);
    await typeIn(oto, "write notes.txt what the walk-through found && run cat notes.txt && describe feature Add the notes");
    await terminalShows(oto, "wrote notes.txt");
    const first = oto.getByTestId("turn-row").filter({ hasText: "Add the notes" });
    await first.waitFor({ timeout: 60000 });
    const listed = await first.innerText();
    expect(listed.includes("feature") && listed.includes("1 files, +1 −0") && listed.includes("not verified"),
      "the turn is on the session's timeline: what it was for, what it changed, and that nothing was verified");
    await first.getByRole("link", { name: "Add the notes" }).click();
    await oto.getByTestId("turn-prompt").filter({ hasText: "write notes.txt what the walk-through found" }).waitFor();
    await oto.getByTestId("turn-step").filter({ hasText: "cat notes.txt" }).click();
    await oto.getByTestId("step-output").filter({ hasText: "what the walk-through found" }).waitFor();
    await oto.locator("button.step", { hasText: "The change" }).click();
    await oto.getByTestId("patch").filter({ hasText: "+what the walk-through found" }).waitFor();
    await oto.getByTestId("unverified").waitFor();
    expect(true, "the turn's page shows the instruction, each step with what it printed, the change as a patch, and says it was not verified");
    await oto.screenshot({ path: "out/29-turn.png", fullPage: true });

    console.log("risk and verification are worked out from what was done");
    await oto.goto(session);
    await terminalShows(oto, "wrote notes.txt");
    await typeIn(oto, "write db/migrations/0001_notes.sql create table notes (id int) && run make() { echo 3 passed; }; make test && describe feature Keep notes in a table");
    await terminalShows(oto, "3 passed");
    await oto.getByRole("link", { name: "Timeline", exact: true }).click();
    const second = oto.getByTestId("turn-row").filter({ hasText: "Keep notes in a table" });
    await second.waitFor({ timeout: 60000 });
    const judged = await second.innerText();
    expect(judged.includes("database schema") && judged.includes("passed"), "a migration is marked as touching the database's schema, and the test that ran as passed");
    await oto.screenshot({ path: "out/30-timeline.png", fullPage: true });

    console.log("one turn is undone, by the person whose session it is");
    await oto.goto(session);
    await terminalShows(oto, "3 passed");
    await typeIn(oto, "write oops.txt this was a mistake && describe fix Try something else");
    await terminalShows(oto, "wrote oops.txt");
    const third = oto.getByTestId("turn-row").filter({ hasText: "Try something else" });
    await third.waitFor({ timeout: 60000 });
    await third.getByRole("link", { name: "Try something else" }).click();
    await oto.getByTestId("patch").filter({ hasText: "+this was a mistake" }).waitFor();
    const turnUrl = oto.url();
    // Not by the project's owner: it is a commit made as oto.
    await owner.goto(turnUrl);
    await owner.getByTestId("turn-prompt").waitFor();
    expect((await owner.getByRole("button", { name: "Undo this turn" }).count()) === 0, "the project's owner reads the turn and is not offered to undo it");
    await oto.getByRole("button", { name: "Undo this turn" }).click();
    await oto.locator("dialog[open]").getByRole("button", { name: "Undo this turn" }).click();
    await oto.getByText("Undone by oto").waitFor({ timeout: 60000 });
    expect(true, "the turn was undone on the session's branch, and says by whom");

    console.log("a command that was allowed and never said it was done");
    await oto.goto(session);
    await terminalShows(oto, "wrote oops.txt");
    await typeIn(oto, "vanish pkill -f no-such-runtime && describe operations Stop something");
    await terminalShows(oto, "says no more of it");
    const fourth = oto.getByTestId("turn-row").filter({ hasText: "Stop something" });
    await fourth.waitFor({ timeout: 60000 });
    expect((await fourth.innerText()).includes("not reported done"), "a turn in which a command was allowed and then never heard of again is marked as that");
    await fourth.getByRole("link", { name: "Stop something" }).click();
    const vanished = oto.getByTestId("turn-step").filter({ hasText: "pkill -f no-such-runtime" });
    await vanished.waitFor({ timeout: 30000 });
    expect((await vanished.innerText()).includes("never said done"), "its page shows the command it was about to run, kept before it ran");
    await vanished.click();
    await oto.getByTestId("step-asked").filter({ hasText: "the AI policy allowed it" }).waitFor();
    await oto.screenshot({ path: "out/30-unreported.png", fullPage: true });

    console.log("a delivery: submitted, checked on the machine, approved by someone else, merged");
    await oto.goto(session);
    await oto.getByRole("button", { name: "Deliver…" }).click();
    const deliver = oto.locator("dialog[open]");
    await field(deliver, "What is being delivered").fill("Notes for the shop");
    await deliver.getByRole("button", { name: "Submit" }).click();
    await oto.getByRole("link", { name: "Notes for the shop" }).click();
    await oto.locator("h1 .badge", { hasText: "waiting for approval" }).waitFor({ timeout: 180000 });
    const checks = await oto.getByTestId("check").allInnerTexts();
    expect(checks.length === 2 && checks.every((check) => check.startsWith("passed")), "both checks ran in a clean copy on the machine and passed");
    expect((await oto.getByRole("button", { name: "Approve and merge" }).count()) === 0 && (await oto.getByText("nobody approves their own delivery here").isVisible()),
      "whoever sent it is not offered to approve it");
    await owner.goto(base);
    await owner.getByTestId("deliveries-for-me").getByRole("link", { name: "Notes for the shop" }).click();
    await owner.getByRole("heading", { name: "What was asked for and what was done" }).waitFor();
    const story = await owner.locator("ol.story").first().innerText();
    expect(story.includes("Add the notes") && story.includes("Keep notes in a table") && story.includes("undone"),
      "whoever approves is shown the story — what each turn was for — with the checks and the change");
    await owner.getByTestId("patch").filter({ hasText: "+what the walk-through found" }).waitFor();
    await owner.screenshot({ path: "out/31-delivery.png", fullPage: true });
    // Approving is what a phone is for.
    const phone = await browser.newContext({ viewport: { width: 390, height: 780 }, locale: "en-US", storageState: "out/owner-state.json" });
    const small = await phone.newPage();
    await small.goto(owner.url());
    await small.getByRole("button", { name: "Approve and merge" }).waitFor({ timeout: 30000 });
    const overflow = await small.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow <= 2, "the delivery fits a phone's screen");
    await small.getByRole("button", { name: "Approve and merge" }).click();
    await small.locator("dialog[open]").getByRole("button", { name: "Approve and merge" }).click();
    await small.getByTestId("delivery-merged").waitFor({ timeout: 180000 });
    await phone.close();
    await oto.getByTestId("delivery-merged").waitFor({ timeout: 60000 });
    expect((await oto.getByTestId("delivery-merged").innerText()).includes("Merged into main"), "approved from the phone, it was merged into the main branch");

    console.log("what the session serves, looked at from the console");
    await oto.goto(session);
    await terminalShows(oto, "wrote oops.txt");
    await typeIn(oto, "write index.html <h1>The shop as oto's session serves it</h1>");
    await terminalShows(oto, "wrote index.html");
    await typeIn(oto, "run (busybox httpd -f -p 127.0.0.1:$PORT -h . >/dev/null 2>&1 &)");
    await terminalShows(oto, "ran it (exit 0)");
    const [preview] = await Promise.all([oto.context().waitForEvent("page"), oto.getByRole("button", { name: "Open preview" }).click()]);
    // What the session started a moment ago may not be listening yet: a
    // person would load the page again, and so does this.
    const served = preview.getByRole("heading", { name: "The shop as oto's session serves it" });
    for (let attempt = 0; !(await served.isVisible()); attempt += 1) {
      if (attempt >= 8) throw new Error(`the preview never showed the page; it shows: ${(await preview.content().catch(() => "(nothing)")).slice(0, 600)}`);
      await served.waitFor({ timeout: 5000 }).catch(() => preview.reload().catch(() => {}));
    }
    expect(new URL(preview.url()).origin === "http://preview:8081", "the page is shown at the preview's own address, not the console's");
    // The page is code PilotTree did not write: it cannot ask the console anything as oto.
    const reach = await preview.evaluate(async (url) => {
      try {
        const reply = await fetch(url, { credentials: "include" });
        return String(reply.status);
      } catch {
        return "blocked";
      }
    }, `${base}/api/v1/me`);
    expect(reach === "blocked", "from that page the console's API cannot be read");
    await preview.screenshot({ path: "out/32-preview.png" });
    // Someone not signed in gets nothing there.
    const stranger = await browser.newContext({ locale: "en-US" });
    const outside = await stranger.newPage();
    const refused = await outside.goto("http://preview:8081/");
    expect(refused.status() === 401, "without a preview opened from the console, the address shows nothing");
    await stranger.close();
    await preview.close();

    console.log("a work item gathers what belongs to one aim");
    await owner.getByRole("link", { name: "Work", exact: true }).click();
    await owner.getByRole("button", { name: "New work item" }).click();
    const make = owner.locator("dialog[open]");
    await field(make, "Title").fill("Notes in the shop");
    await field(make, "About which node").selectOption({ label: "app" });
    await make.getByRole("button", { name: "Make", exact: true }).click();
    await owner.getByRole("heading", { name: "Notes in the shop" }).waitFor();
    await oto.goto(session);
    await oto.getByRole("button", { name: "Link to a work item" }).click();
    await oto.locator("dialog[open]").getByRole("button", { name: "Link", exact: true }).click();
    await oto.getByText("For the work item").waitFor({ timeout: 30000 });
    await owner.reload();
    await owner.getByTestId("work-links").getByRole("link", { name: "oto's work" }).waitFor({ timeout: 30000 });
    await owner.getByTestId("turn-row").filter({ hasText: "Add the notes" }).waitFor({ timeout: 30000 });
    expect(true, "the work item shows the session that works on it, and what was done for it");
    await owner.screenshot({ path: "out/33-work-item.png", fullPage: true });

    console.log("a node's activity, and who ran what");
    await owner.goto(`${base}/tree`);
    await openNode(owner, /app$/, "Activity");
    await owner.locator("ul.timeline li.event", { hasText: "A delivery was merged: Notes for the shop" }).waitFor({ timeout: 30000 });
    await owner.getByTestId("turn-row").filter({ hasText: "Keep notes in a table" }).waitFor();
    // Most turns only ask something. Those that changed something are a short list.
    const all = await owner.getByTestId("turn-row").count();
    await owner.getByTestId("timeline-changed").check();
    await owner.waitForFunction((before) => document.querySelectorAll('[data-testid="turn-row"]').length < before, all, { timeout: 30000 });
    const changed = await owner.getByTestId("turn-row").allInnerTexts();
    expect(changed.length >= 4 && changed.every((row) => !row.includes("no files changed")), `of ${all} turns, the ${changed.length} that changed something are shown alone`);
    await owner.getByTestId("timeline-changed").uncheck();
    const finder = owner.locator("section.card", { hasText: "Find a command or a file" });
    await finder.locator("input").fill("cat notes.txt");
    await finder.getByRole("button", { name: "Look" }).click();
    const found = await finder.getByTestId("found-steps").innerText();
    expect(found.includes("oto") && found.includes("cat notes.txt"), "looking for a command finds who ran it, where and in which turn");
    await owner.screenshot({ path: "out/34-activity.png", fullPage: true });
    expect(errors.length === 0, `no errors in the browser: ${errors.join("; ")}`);
    await keepOto();
    await save();
  } else if (phase === "memory") {
    // What one session writes down the next is told and finds; taken back,
    // it is not; a page for people; a session's work handed to someone who
    // carries it on; and what the week was spent on.
    const { page: owner, save } = await ownerPage(browser);
    const ids = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));
    const { page: oto, save: keepOto } = await memberPage(browser, "oto");
    const { page: pam, save: keepPam } = await memberPage(browser, "pam");
    for (const page of [oto, pam]) page.on("pageerror", (error) => errors.push(String(error)));
    const startSession = async (page, name) => {
      const dialog = page.locator("dialog[open]");
      await field(dialog, "Name").fill(name);
      await field(dialog, "AI runtime").selectOption({ label: "Stand-in runtime (no AI)" });
      await dialog.getByRole("button", { name: "Start" }).click();
      await page.waitForURL(/\/session\//, { timeout: 30000 });
      await terminalShows(page, "stand-in runtime", 120000);
      await page.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 30000 });
    };

    console.log("a session's AI writes down what it learned, and someone looks first");
    await oto.goto(`${base}/session/${ids.oto}`);
    await oto.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 120000 });
    await terminalShows(oto, ">");
    await typeIn(oto, 'mcp memory_propose {"kind":"pitfall","summary":"The notes table has no index","body":"Add one before it grows past a few thousand rows.","paths":["notes.txt"]}');
    await terminalShows(oto, "Proposed");
    await owner.goto(base);
    await owner.getByTestId("memory-for-me").getByRole("link", { name: "The notes table has no index" }).click();
    await owner.getByText("No session is told this yet").waitFor();
    const entry = owner.getByTestId("memory-entry");
    expect((await entry.innerText()).includes("by their AI") && (await entry.innerText()).includes("notes.txt"),
      "what oto's AI wrote waits on the owner's page: who wrote it, in which session, about which file");
    await owner.screenshot({ path: "out/35-memory-proposed.png", fullPage: true });
    const short = owner.url().split("/memory/")[1].slice(0, 8);
    await owner.getByRole("button", { name: "Approve", exact: true }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Approve", exact: true }).click();
    await entry.locator(".badge", { hasText: "In effect" }).waitFor({ timeout: 30000 });
    expect(true, "approved, the entry is in effect");

    console.log("the next session is told it as it starts, finds it and reads it");
    await pam.goto(`${base}/tree`);
    await openNode(pam, /app$/, "Sessions");
    await pam.getByRole("button", { name: "New session" }).click();
    await startSession(pam, "pam looks again");
    await terminalShows(pam, "told at the start");
    await terminalShows(pam, "[pitfall] The notes table has no index");
    await typeIn(pam, 'mcp memory_search {"query":"index table"}');
    await terminalShows(pam, "tool result");
    await typeIn(pam, `mcp memory_get {"id":"${short}"}`);
    await terminalShows(pam, "Add one before it grows");
    expect(true, "pam's new session is told the entry as it starts, finds it by its words and reads it in full");
    await pam.screenshot({ path: "out/36-memory-told.png", fullPage: true });

    console.log("taken back, no session finds it any more");
    await owner.reload();
    await owner.getByTestId("memory-uses").locator("tr", { hasText: "pam" }).first().waitFor({ timeout: 30000 });
    expect(true, "the entry's page says which sessions were handed it");
    await owner.getByRole("button", { name: "Take back", exact: true }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Take back", exact: true }).click();
    await entry.locator(".badge", { hasText: "Taken back" }).waitFor({ timeout: 30000 });
    await typeIn(pam, 'mcp memory_search {"query":"notes index"}');
    await terminalShows(pam, "Nothing in the shared memory");
    await typeIn(pam, `mcp memory_get {"id":"${short}"}`);
    await terminalShows(pam, "tool error");
    expect(true, "once taken back the entry is neither found nor read by a session, and is kept for those who decide");
    await owner.screenshot({ path: "out/37-memory-revoked.png", fullPage: true });

    console.log("a page for people, on the node");
    await owner.goto(`${base}/tree`);
    await openNode(owner, /app$/, "Memory and manual");
    await owner.getByText("This node has no page yet").waitFor();
    await owner.getByRole("button", { name: "Write the page" }).click();
    const editor = owner.locator("dialog[open]");
    await field(editor, "Title").fill("The shop's app");
    await field(editor, "The page").fill("## What this is\n\nThe shop's storefront.\n\n## Whom to ask\n\nOlivia.\n");
    await editor.getByRole("button", { name: "Save" }).click();
    await owner.getByTestId("manual").getByText("The shop's storefront.").waitFor({ timeout: 30000 });
    await pam.goto(`${base}/tree`);
    await openNode(pam, /app$/, "Memory and manual");
    await pam.getByTestId("manual").getByText("The shop's storefront.").waitFor({ timeout: 30000 });
    expect(true, "the owner writes and publishes the node's page, and a member reads it");
    await owner.screenshot({ path: "out/38-manual.png", fullPage: true });

    console.log("a session's work is handed to someone who carries it on");
    await oto.goto(`${base}/session/${ids.oto}`);
    await oto.getByRole("button", { name: "Hand over", exact: true }).click();
    const give = oto.locator("dialog[open]");
    await field(give, "For").selectOption({ label: "Pam Member" });
    await field(give, "Where it stands, in your words").fill("The notes are in; searching them is not started.");
    await give.getByRole("button", { name: "Hand over", exact: true }).click();
    await oto.waitForURL(/\/handover\//, { timeout: 30000 });
    await oto.getByTestId("handover").locator(".badge", { hasText: "Ready to be taken" }).waitFor({ timeout: 90000 });
    const stands = await oto.getByTestId("handover-summary").innerText();
    expect(stands.includes("Add the notes") && stands.includes("notes.txt") && stands.includes("searching them is not started") && !stands.includes("what the walk-through found"),
      "the handover says where the work stands — turns, files, the note — and nothing of what was said in the session");
    await oto.screenshot({ path: "out/39-handover.png", fullPage: true });
    await pam.goto(base);
    await pam.getByTestId("handovers-for-me").getByRole("link", { name: "oto's work" }).click();
    await pam.getByRole("button", { name: "Carry it on", exact: true }).click();
    await startSession(pam, "the notes, carried on");
    await pam.getByTestId("carries-on").waitFor({ timeout: 30000 });
    await typeIn(pam, "run cat notes.txt");
    await terminalShows(pam, "what the walk-through found");
    await typeIn(pam, "env USER");
    await terminalShows(pam, "USER=pt-pam");
    expect(true, "pam carries the work on in a session of her own, as herself, that begins where oto's branch was");
    await pam.screenshot({ path: "out/40-carried-on.png", fullPage: true });
    await oto.reload();
    await oto.getByText("Taken by pam.").waitFor({ timeout: 30000 });

    console.log("what the week was spent on");
    await owner.goto(`${base}/tree`);
    await openNode(owner, /app$/, "Memory and manual");
    await owner.getByRole("button", { name: "The last seven days" }).click();
    const week = await owner.getByTestId("document").innerText();
    expect(week.includes("Who worked on it") && week.includes("Add the notes") && week.includes("Notes for the shop"),
      "the week's report lists who worked on the repository, what was done and what was delivered");
    await owner.screenshot({ path: "out/41-week.png", fullPage: true });
    expect(errors.length === 0, `no errors in the browser: ${errors.join("; ")}`);
    await keepOto();
    await keepPam();
    await save();
  } else if (phase === "map") {
    // What dev-1 holds is found; someone puts it on the map; the map draws
    // what was found between them; the machine is asked to watch a file.
    const { page: owner, secret, save } = await ownerPage(browser);
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("what the machine holds waits, on no map");
    await owner.goto(`${base}/found`);
    const rows = owner.getByTestId("found-items").locator("tr");
    await rows.filter({ hasText: "shop.test" }).waitFor({ timeout: 120000 });
    await rows.filter({ hasText: "shop-web:1" }).waitFor({ timeout: 60000 });
    const waiting = await owner.getByTestId("found-items").innerText();
    expect(waiting.includes("Container") && waiting.includes("Site") && waiting.includes("leads to web") && !waiting.includes("pilottree-agent"),
      "the container and the name its proxy answers to are listed, with where the name leads — and not PilotTree's own services");
    await owner.goto(`${base}/map`);
    await owner.getByTestId("map-group").filter({ hasText: "dev-1" }).getByText("2 not on the map").waitFor({ timeout: 30000 });
    const before = await owner.getByTestId("map").innerText();
    expect(!before.includes("shop.test") && before.includes("shop"),
      "nothing found is on the map by itself: dev-1 shows the service put there by hand, and that things wait");
    await owner.screenshot({ path: "out/42-found.png", fullPage: true });

    console.log("put on the map");
    await owner.getByTestId("map-group").filter({ hasText: "dev-1" }).getByText(/\d+ not on the map/).click();
    for (const name of ["web", "shop.test"]) await owner.getByRole("checkbox", { name, exact: true }).check();
    await owner.getByRole("button", { name: "Put on the map (2)" }).click();
    await owner.getByRole("checkbox", { name: "shop.test", exact: true }).waitFor({ state: "detached", timeout: 30000 });
    await owner.goto(`${base}/map`);
    const group = owner.getByTestId("map-group").filter({ hasText: "dev-1" });
    await group.getByTestId("map-node").filter({ hasText: "shop.test" }).waitFor({ timeout: 30000 });
    await group.getByTestId("map-node").filter({ hasText: /Service\s+web/ }).waitFor();
    // The site went under what its proxy leads to, though both were picked at once.
    await group.locator("li", { has: owner.getByTestId("map-node").filter({ hasText: /Service\s+web/ }) }).getByTestId("map-node").filter({ hasText: "shop.test" }).waitFor();
    // The connection the proxy's configuration told of, and — once the
    // name has been looked up — the one from the name to its machine.
    await owner.locator(".map-legend label", { hasText: /http/i }).waitFor({ timeout: 30000 });
    await owner.locator(".map-legend label", { hasText: /dns/i }).waitFor({ timeout: 90000 });
    await owner.waitForFunction(() => document.querySelectorAll(".map-edges path").length >= 2, null, { timeout: 30000 });
    expect(true, "the map shows the container and its site on dev-1, joined by the connections that were found");
    await group.getByTestId("map-node").filter({ hasText: /Service\s+web/ }).click();
    const side = owner.getByTestId("map-side");
    await side.getByTestId("map-found").filter({ hasText: "shop/web" }).waitFor();
    expect((await side.innerText()).includes("shop-web:1"), "beside the map: what the node is on its machine right now — its image and state");
    await owner.screenshot({ path: "out/43-map.png", fullPage: true });

    console.log("the machine is asked to keep an eye on a file");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Machine" }).click();
    const watched = owner.getByTestId("watched-files");
    await watched.getByRole("button", { name: "Choose the files" }).click();
    await owner.locator("dialog[open] textarea").fill("/etc/shop/app.conf\n/etc/shadow");
    await owner.locator("dialog[open]").getByRole("button", { name: "Save" }).click();
    await watched.locator("tr", { hasText: "/etc/shop/app.conf" }).locator("code").nth(1).waitFor({ timeout: 60000 });
    await watched.locator("tr", { hasText: "/etc/shadow" }).getByText("not below a directory").waitFor({ timeout: 60000 });
    expect(true, "the machine reports a fingerprint of the file it lets be watched, and refuses the one outside what its own configuration names");

    console.log("where alerts come from");
    await owner.goto(`${base}/admin/alerts`);
    await field(owner.locator("section.card", { hasText: "Where alerts come from" }), "Name").fill("monitoring");
    await owner.getByRole("button", { name: "Add a source" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("Give this to your monitoring tool"));
    const given = owner.locator("dialog[open]");
    const [address, token] = await given.locator("code, input").evaluateAll((nodes) => nodes.map((node) => node.value ?? node.textContent).filter((value) => /^(http|pth_)/.test(value ?? "")));
    expect(Boolean(address?.includes("/api/v1/hooks/alerts/")) && Boolean(token?.startsWith("pth_")), "the source's address and its token are shown, once");
    writeFileSync("out/alert-address.txt", address);
    writeFileSync("out/alert-token.txt", token);
    await given.getByRole("button", { name: "Close" }).click();
    expect(errors.length === 0, `no errors in the browser: ${errors.join("; ")}`);
    await save();
  } else if (phase === "map-drift") {
    // Someone stopped the container and changed the file, on the machine.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/map`);
    const group = owner.getByTestId("map-group").filter({ hasText: "dev-1" });
    const web = group.getByTestId("map-node").filter({ hasText: /Service\s+web/ });
    await web.getByText("stopped").waitFor({ timeout: 120000 });
    expect(true, "the container was stopped on the machine: the map marks its node as stopped");
    await web.click();
    await owner.getByTestId("map-side").getByText("It is there and does not run.").waitFor();
    // The file changed, and nothing done through PilotTree explains it.
    await group.locator(".map-head").click();
    await owner.getByTestId("map-side").getByText("with nothing done through PilotTree to explain it").waitFor({ timeout: 120000 });
    expect(true, "the watched file changed by hand: dev-1 is marked as changed, of unknown origin");
    await owner.screenshot({ path: "out/44-map-differs.png", fullPage: true });
    await save();
  } else if (phase === "map-incident") {
    // The container is back, from another image; an alert came in; a
    // content pack is installed and nodes are made from its template.
    const { page: owner, secret, save } = await ownerPage(browser);
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));
    await owner.goto(`${base}/map`);
    const group = owner.getByTestId("map-group").filter({ hasText: "dev-1" });
    const web = group.getByTestId("map-node").filter({ hasText: /Service\s+web/ });
    await web.getByText("changed").waitFor({ timeout: 120000 });
    expect(!(await web.innerText()).includes("stopped"), "running again from another image: no longer stopped, and marked as changed by itself");

    console.log("the alert opened an incident about the node");
    await owner.getByRole("link", { name: /^Incidents \(1\)$/ }).click();
    const row = owner.getByTestId("incidents").locator("tr", { hasText: "The shop answers slowly" });
    await row.waitFor({ timeout: 30000 });
    expect((await row.innerText()).includes("web") && (await row.innerText()).includes("1 firing"), "the incident is about the node the alert named, and says an alert fires");
    await row.getByRole("link", { name: "The shop answers slowly" }).click();
    const incident = owner.getByTestId("incident");
    await incident.getByTestId("incident-alerts").getByText("monitoring").waitFor();
    await incident.locator("textarea").first().fill("The container had been stopped by hand.");
    await incident.getByRole("button", { name: "Add it" }).click();
    await incident.getByTestId("incident-updates").getByText("The container had been stopped by hand.").waitFor({ timeout: 30000 });
    await incident.locator("textarea").last().fill("Stopped by hand during a test; started again.");
    await incident.getByRole("button", { name: "Close it" }).click();
    await incident.locator("h1 .badge", { hasText: "Closed" }).waitFor({ timeout: 30000 });
    expect(true, "what was done is said on the incident, and it is closed with what it was");
    await owner.screenshot({ path: "out/45-incident.png", fullPage: true });

    console.log("a content pack: read through, installed, and nodes made from its template");
    await owner.goto(`${base}/admin/packs`);
    await owner.getByTestId("pack-text").fill(readFileSync("out/pack.toml", "utf8"));
    await owner.getByRole("button", { name: "Read it" }).click();
    const contents = owner.getByTestId("pack-contents");
    await contents.waitFor({ timeout: 30000 });
    const shown = await contents.innerText();
    expect(shown.includes("web-service.database") && shown.includes("docker compose up -d") && (await owner.getByTestId("pack-problems").count()) === 0,
      "all of the pack is shown before it is installed: the kinds it defines, and the commands its template would deploy with");
    await owner.getByRole("button", { name: "Install it" }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("packs").getByText("A small web service"));
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("button", { name: "From a template" }).click();
    const dialog = owner.locator("dialog[open]");
    await field(dialog, "What the service is called").fill("blog");
    await dialog.getByRole("button", { name: "Make them" }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("template-made"));
    const made = await owner.getByTestId("template-made").innerText();
    expect(made.includes("blog, blog.example.com, blog-db"), "the template made its three nodes under dev-1");
    await owner.locator("dialog[open]").getByRole("button", { name: "Close" }).click();
    await owner.locator(".tree a").filter({ hasText: "blog-db" }).waitFor({ timeout: 30000 });
    await owner.goto(`${base}/map`);
    await owner.getByTestId("map-group").filter({ hasText: "dev-1" }).getByTestId("map-node").filter({ hasText: "blog-db" }).waitFor({ timeout: 30000 });
    await owner.screenshot({ path: "out/46-map-with-template.png", fullPage: true });

    console.log("the tree as a file");
    await owner.goto(`${base}/tree`);
    await owner.getByRole("button", { name: "As a file" }).click();
    const file = await owner.getByTestId("tree-file").innerText();
    expect(file.includes('"pilottree.tree/1"') && file.includes('"blog-db"') && file.includes('"shop.test"'), "the tree comes out as a file that names the nodes made by hand, found, and made from the template");
    expect(errors.length === 0, `no errors in the browser: ${errors.join("; ")}`);
    await save();
  } else if (phase === "browser") {
    // A machine is named for people's own browsers; two people each make
    // theirs; each is shown their own and nobody else's.
    const { page: owner, secret, save } = await ownerPage(browser);
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("a machine is named for browsers");
    await owner.goto(`${base}/browser`);
    await owner.getByText("Browsers are not set up on this server.").waitFor();
    expect(true, "until a machine is named, nobody is offered a browser");
    // dev-1's own configuration switched them on a moment ago.
    const host = owner.getByTestId("browser-host");
    for (let attempt = 0; ; attempt += 1) {
      await owner.goto(`${base}/admin/settings`);
      await host.waitFor();
      if ((await host.locator("option", { hasText: "dev-1" }).count()) > 0) break;
      if (attempt > 40) throw new Error("dev-1 never said that it runs browsers");
      await owner.waitForTimeout(2000);
    }
    await host.selectOption({ label: "dev-1 (runs up to 2 at once)" });
    await field(owner.locator("main"), "A browser nobody looks at stops after \\(minutes\\)").fill("1");
    await owner.getByRole("button", { name: "Save" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("Saved."));
    expect(true, "browsers are made on dev-1, which says it runs two at once, and stop when nobody has looked for a minute");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("Demo project").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.getByLabel("Who").selectOption({ label: "Member" });
    await owner.getByLabel("Capability").selectOption({ label: "Use the virtual browser — changes" });
    await owner.getByLabel("Reason").fill("a browser each");
    await owner.getByRole("button", { name: "Add a grant" }).click();
    await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: "a browser each" }));

    console.log("one's own browser");
    await owner.getByRole("link", { name: "Browser", exact: true }).click();
    await owner.getByRole("heading", { name: "My browser" }).waitFor();
    expect((await owner.getByTestId("browser-state").innerText()) === "Not made yet", "olivia has no browser until she makes one");
    await owner.getByRole("button", { name: "Make my browser" }).click();
    const screen = owner.frameLocator('[data-testid="browser-screen"]');
    await screen.getByRole("heading", { name: "A stand-in for a browser" }).waitFor({ timeout: 120000 });
    await owner.getByTestId("browser-state").filter({ hasText: "Running" }).waitFor({ timeout: 30000 });
    const shownAt = await owner.getByTestId("browser-screen").getAttribute("src");
    expect(shownAt.startsWith("http://server:8082/"), "her browser is shown in the console, from an address that is not the console's");
    expect((await owner.getByTestId("browser").innerText()).includes("The addresses this browser goes to are recorded"), "and she is told what of it is recorded");
    await owner.screenshot({ path: "out/47-browser.png", fullPage: true });
    // The address worked once: opened again by anyone, it opens nothing.
    const again = await owner.context().newPage();
    const reply = await again.goto(shownAt);
    expect(reply.status() === 401, "the address that opened it opens nothing a second time");
    await again.close();

    const { page: ned, save: keepNed } = await memberPage(browser, "ned");
    await ned.goto(`${base}/browser`);
    await ned.getByRole("button", { name: "Make my browser" }).click();
    await ned.frameLocator('[data-testid="browser-screen"]').getByRole("heading", { name: "A stand-in for a browser" }).waitFor({ timeout: 120000 });
    expect((await ned.getByTestId("browsers-others").count()) === 0, "ned has a browser of his own, and is shown nobody else's — not even that one exists");
    await owner.reload();
    const others = owner.getByTestId("browsers-others");
    await others.locator("tr", { hasText: "ned" }).filter({ hasText: "Running" }).waitFor({ timeout: 30000 });
    expect(!(await others.innerText()).includes("olivia"), "whoever manages the machine sees that ned's is there and running — with no way to look into it");

    console.log("where nodes are entered");
    await owner.goto(`${base}/entrances`);
    await owner.getByTestId("entrances").locator("tr", { hasText: "shop.test" }).getByText("https://shop.test").waitFor();
    expect(true, "the page a browser opens on lists where the nodes one sees are entered");
    await owner.goto(`${base}/map`);
    await owner.getByTestId("map-node").filter({ hasText: "shop.test" }).first().click();
    const entrance = owner.getByTestId("map-side").getByTestId("entrance");
    await entrance.getByRole("button", { name: "Open in my browser" }).click();
    // The stand-in has no channel to be driven through: that is said.
    await entrance.getByText(/could not be opened in the browser/).waitFor({ timeout: 60000 });
    expect(true, "a node's entrance can be sent to one's own browser from the map — and a browser that cannot be driven says so");
    expect(errors.length === 0, `no errors in the page (${errors.join("; ")})`);
    await save();
    await keepNed();
  } else if (phase === "browser-idle") {
    // Nobody looks: the browsers stop by themselves, and say why.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/browser`);
    await owner.getByTestId("browser-state").filter({ hasText: "Stopped" }).waitFor({ timeout: 240000 });
    await owner.getByText("stopped because nobody was looking").waitFor();
    await owner.getByTestId("browsers-others").locator("tr", { hasText: "ned" }).filter({ hasText: "Stopped" }).waitFor({ timeout: 60000 });
    expect(true, "with nobody looking for a minute, both browsers were stopped, and each says why");
    await owner.screenshot({ path: "out/48-browser-stopped.png", fullPage: true });
    await save();
  } else if (phase === "browser-gone") {
    // Opened again it is the same browser; an account that is disabled
    // takes its browser with it.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/browser`);
    await owner.getByRole("button", { name: "Open", exact: true }).click();
    await owner.frameLocator('[data-testid="browser-screen"]').getByRole("heading", { name: "A stand-in for a browser" }).waitFor({ timeout: 120000 });
    await owner.getByTestId("browser-state").filter({ hasText: "Running" }).waitFor({ timeout: 30000 });
    expect(true, "opened again, olivia's browser runs again");
    await owner.goto(`${base}/admin`);
    await owner.locator("tr", { hasText: "ned" }).getByRole("button", { name: "Manage" }).click();
    await owner.locator("dialog[open]").last().getByRole("button", { name: "Disable" }).click();
    const asked = owner.locator("dialog[open]").last();
    expect((await asked.innerText()).includes("Their browser, if they have one, is removed"), "disabling an account says what becomes of its browser");
    await asked.getByRole("button", { name: "Disable" }).click();
    await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: "ned" }).getByText("disabled"));
    await owner.goto(`${base}/browser`);
    await owner.getByRole("heading", { name: "My browser" }).waitFor();
    await owner.getByTestId("browsers-others").waitFor({ state: "detached", timeout: 60000 });
    expect(true, "ned's account is disabled, and his browser is no longer anyone's");
    await save();
  } else if (phase === "modules") {
    // A module someone else wrote: read before it is installed, switched
    // on for the one machine whose own configuration names its signer,
    // what it finds put on the map, one of its operations done by someone
    // who was granted it.
    const { page: owner, secret, save } = await ownerPage(browser);
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("a module's package is read before anything is installed");
    await owner.goto(`${base}/admin/extensions`);
    await owner.getByText("No module is installed.").waitFor();
    await owner.getByTestId("extension-package").setInputFiles("out/bench-0.1.0.tar.gz");
    await owner.getByTestId("extension-signature").setInputFiles("out/bench-0.1.0.tar.gz.sig");
    const install = owner.locator("section.card", { hasText: "Install a module" });
    await install.getByRole("button", { name: "Read it" }).click();
    await install.getByTestId("extension-contents").waitFor({ timeout: 30000 });
    const read = await install.innerText();
    expect(read.includes("Signed by") && read.includes("python3 ./main.py") && read.includes("Programs: python3"),
      "it says who signed it, what it is started with and what it says it needs");
    expect(read.includes("ext.bench.device") && read.includes("ext.bench.flash") && read.includes("changes something") && read.includes("cannot be undone") && read.includes("firmware"),
      "it says what it adds: a kind of node, and each operation with its capability and what it does");
    const would = await install.getByTestId("extension-machines").locator("tr", { hasText: "dev-1" }).innerText();
    expect(would.includes("lists who signed this") && would.includes("modules run as a user of their own there"),
      "and what each machine would say: dev-1's own configuration names this signer, and runs modules as users of their own");
    expect((await owner.getByTestId("extension").count()) === 0, "nothing is installed by looking");
    await owner.screenshot({ path: "out/51-module-read.png", fullPage: true });

    console.log("installed, and switched on for one machine");
    await install.getByRole("button", { name: "Install", exact: true }).click();
    const module = owner.getByTestId("extension").filter({ hasText: "Bench devices" });
    await confirmIfAsked(owner, secret, module);
    const machine = module.getByTestId("extension-machines").locator("tr", { hasText: "dev-1" });
    await machine.getByRole("button", { name: "Switch on" }).click();
    await confirmIfAsked(owner, secret, machine.getByRole("button", { name: "Switch off" }));
    await machine.getByTestId("extension-state").filter({ hasText: "ready" }).waitFor({ timeout: 120000 });
    expect(true, "dev-1 fetched the package, checked who signed it and has it ready");
    await owner.screenshot({ path: "out/52-module-on.png", fullPage: true });

    console.log("what the module found on the machine is put on the map");
    await owner.goto(`${base}/map`);
    await owner.getByTestId("map-group").filter({ hasText: "dev-1" }).getByText(/\d+ not on the map/).click({ timeout: 120000 });
    await owner.getByRole("checkbox", { name: "sensor-1", exact: true }).check({ timeout: 60000 });
    await owner.getByRole("button", { name: "Put on the map (1)" }).click();
    await owner.getByRole("checkbox", { name: "sensor-1", exact: true }).waitFor({ state: "detached", timeout: 30000 });
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree a").filter({ hasText: "sensor-1" }).click();
    await owner.getByRole("heading", { name: "sensor-1" }).waitFor();
    expect((await owner.locator("main").innerText()).includes("ext.bench.device"), "the device is a node of the module's own kind");

    console.log("nobody may use it until they are granted one of its capabilities");
    await owner.getByRole("link", { name: "Operations", exact: true }).click();
    await owner.getByRole("heading", { name: "What has been done here" }).waitFor({ timeout: 30000 }).catch(() => {});
    expect((await owner.getByTestId("module-operations").count()) === 0, "the project's owner is offered none of the module's operations: installing granted nothing");
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    for (const capability of ["ext.bench.identify", "ext.bench.flash"]) {
      await owner.getByLabel("Who").selectOption({ label: "Member" });
      await owner.getByLabel("Capability").selectOption(capability);
      await owner.getByLabel("Reason").fill(`the bench: ${capability}`);
      await owner.getByRole("button", { name: "Add a grant" }).click();
      await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: `the bench: ${capability}` }));
    }
    expect(true, "members are granted the module's two operations on dev-1 and below, like any capability");

    console.log("a member does one of its operations");
    const { page: pam, save: keepPam } = await memberPage(browser, "pam");
    pam.on("pageerror", (error) => errors.push(String(error)));
    await pam.goto(`${base}/tree`);
    await openNode(pam, "sensor-1", "Operations");
    const offered = pam.getByTestId("module-operations");
    await offered.waitFor({ timeout: 30000 });
    await field(offered, "Operation").selectOption({ label: "Write firmware to the device — Bench devices (example)" });
    await field(offered, "The firmware version to write").fill("1.5.0");
    await field(offered, "What it is for").fill("the fix for the sensor");
    await offered.getByRole("button", { name: "Run", exact: true }).click();
    const done = pam.getByTestId("operation").first();
    await done.locator(".badge", { hasText: "done" }).waitFor({ timeout: 60000 });
    expect((await done.innerText()).includes("bench: flash sensor-1 verify=true version=1.5.0"), "the operation is in the node's history, with what it was told");
    await done.getByRole("link").click();
    await pam.locator("pre.output", { hasText: "erasing 1.4.0" }).waitFor({ timeout: 30000 });
    const kept = await pam.locator("main").innerText();
    expect(kept.includes("writing 1.5.0") && kept.includes("read back: the same") && kept.includes("extension module") && kept.includes("cannot be undone"),
      "what the module said as it went is kept, and the operation carries the marks the module's own description gives it");
    await pam.screenshot({ path: "out/53-module-operation.png", fullPage: true });
    expect(errors.length === 0, `no page error: ${errors.join("; ")}`);
    await keepPam();
    await save();
  } else if (phase === "codex-unready") {
    // A second kind of AI runtime, on a machine that offers it and is not
    // set up for it yet: nothing of it is started.
    const { page: pam, save } = await memberPage(browser, "pam");
    await pam.goto(`${base}/tree`);
    await openNode(pam, /app$/, "Sessions");
    await pam.getByRole("button", { name: "New session" }).click();
    const dialog = pam.locator("dialog[open]");
    await field(dialog, "Name").fill("pam with the second runtime");
    await field(dialog, "AI runtime").selectOption({ label: "Codex" });
    await dialog.getByRole("button", { name: "Start" }).click();
    await pam.waitForURL(/\/session\//, { timeout: 30000 });
    writeFileSync("out/codex-session.txt", pam.url().split("/session/")[1]);
    await terminalShows(pam, "this machine is not set up for Codex", 120000);
    await terminalShows(pam, "pt-agent runtime-hooks codex > /etc/codex/hooks.json");
    expect(true, "on a machine not set up for it the runtime is not started: the session says why, and what whoever looks after the machine does");
    await pam.getByRole("button", { name: "Stop", exact: true }).click();
    await pam.locator("dialog[open]").getByRole("button", { name: "Stop", exact: true }).click();
    await pam.locator("h1 .badge", { hasText: "stopped" }).waitFor({ timeout: 30000 });
    await save();
  } else if (phase === "codex") {
    // The machine is set up. The same session, started again: the
    // runtime's turns are recorded like any other's, and it is held to
    // the same policy.
    const { page: pam, save } = await memberPage(browser, "pam");
    const errors = [];
    pam.on("pageerror", (error) => errors.push(String(error)));
    const id = readFileSync("out/codex-session.txt", "utf8").trim();
    await pam.goto(`${base}/session/${id}`);
    await pam.getByRole("button", { name: "Start", exact: true }).click();

    console.log("not signed in yet: the session's page says where to sign in, and what to enter there");
    const signIn = pam.getByTestId("sign-in");
    await signIn.getByTestId("sign-in-link").waitFor({ timeout: 120000 });
    expect((await signIn.locator("h2").innerText()) === "Sign in to Codex", "the session's page says its runtime waits for pam to sign in");
    expect((await signIn.getByTestId("sign-in-link").getAttribute("href")) === "https://auth.openai.com/codex/device",
      "with the page to open, at the runtime's own provider, as the runtime printed it");
    expect((await signIn.getByTestId("sign-in-link").innerText()).includes("auth.openai.com"), "and the link says where it leads");
    await signIn.getByTestId("sign-in-code").getByText("AB12-CD345", { exact: true }).waitFor({ timeout: 30000 });
    expect((await signIn.locator("label.field").count()) === 0, "this runtime gives a code to enter on its page, and asks for none back");
    await pam.locator("h1 .badge", { hasText: "waiting for you to sign in" }).waitFor({ timeout: 30000 });
    await terminalShows(pam, "https://auth.openai.com/codex/device");
    expect(true, "the same sign-in is in the session's terminal: the page shows what the runtime printed there");
    await pam.screenshot({ path: "out/54-sign-in-device.png", fullPage: true });
    // (The stand-in has no page: Enter at its terminal is the code entered there.)
    await typeIn(pam, "");
    await signIn.waitFor({ state: "detached", timeout: 60000 });
    expect(true, "signed in, the runtime starts and nothing of the sign-in is shown any more");
    await terminalShows(pam, "Codex stand-in — sandbox read-only, approvals on-request", 120000);
    await terminalShows(pam, "told at the start:");
    await pam.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 60000 });
    expect(true, "the runtime is started so that it asks before it changes anything, and is told where it is as it starts");

    console.log("a file: the repository lets an AI change files, so it goes ahead when it asks");
    await terminalShows(pam, "codex>");
    await typeIn(pam, "edit codex-notes.txt written by the second runtime");
    await terminalShows(pam, "apply_patch: allowed by the machine's hook");
    await terminalShows(pam, "edited codex-notes.txt");
    const turn = pam.getByTestId("turn-row").filter({ hasText: "1 files, +1 −0" });
    await turn.waitFor({ timeout: 60000 });
    expect(true, "its turn is on the session's timeline like any other, with what it changed");
    await turn.getByRole("link").first().click();
    await pam.getByTestId("turn-prompt").filter({ hasText: "edit codex-notes.txt written by the second runtime" }).waitFor();
    await pam.getByTestId("turn-step").filter({ hasText: "apply_patch" }).waitFor();
    expect((await pam.locator("main").innerText()).includes("stand-in"), "the record says which model it was, as the runtime said");
    await pam.screenshot({ path: "out/54-second-runtime-turn.png", fullPage: true });

    console.log("a command: where an AI asks first on the machine, its person is asked");
    // (An earlier step left dev-1 at "full".)
    const { page: owner, secret, save: keepOwner } = await ownerPage(browser);
    const policy = async (name) => {
      await owner.goto(`${base}/tree`);
      await owner.locator(".tree").getByText("dev-1").click();
      await owner.getByRole("link", { name: "Permissions" }).click();
      await owner.getByRole("button", { name, exact: true }).click();
    };
    await policy("Ask first");
    await confirmIfAsked(owner, secret, owner.getByText("waits for a person to approve it"));
    await pam.goto(`${base}/session/${id}`);
    await terminalShows(pam, "codex>");
    // (The machine is told of a changed policy within a few seconds.)
    await pam.waitForTimeout(8000);
    await typeIn(pam, "run cat codex-notes.txt");
    await terminalShows(pam, "Allow Bash? [y/n]");
    await pam.locator("h1 .badge", { hasText: "waiting for approval" }).waitFor({ timeout: 30000 });
    expect(true, "PilotTree says nothing where the policy has a person asked: the runtime asks, and the session shows that it waits");
    await typeIn(pam, "y");
    await terminalShows(pam, "ran it: exit 0");
    await pam.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 30000 });

    console.log("PilotTree's own tools, through the server the runtime was told of");
    await typeIn(pam, 'tool node_list {}');
    await terminalShows(pam, "dev-1");
    await terminalShows(pam, "called node_list");
    expect(true, "the runtime reaches PilotTree's tools, which are told which session it is by variables named, not written");
    // (As the steps that follow found it.)
    await policy("Full");
    await owner.locator("dialog[open]").getByRole("button", { name: "Yes, allow it" }).click();
    await confirmIfAsked(owner, secret, owner.getByText("An AI may do what its owner may do, directly."));

    console.log("the machine's page says which runtimes it keeps for its sessions, and how the others get there");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("dev-1").click();
    await owner.getByRole("link", { name: "Machine", exact: true }).click();
    const runtimes = owner.getByTestId("machine-runtimes");
    await runtimes.getByText("Codex: this machine keeps a copy for every session (codex-cli 0.0.0-standin).").waitFor({ timeout: 60000 });
    const kept = await runtimes.innerText();
    expect(kept.includes("Claude Code: this machine keeps no copy") && kept.includes("sudo pt-agent runtime install claude-code"),
      "the one it keeps with its version, the one it does not with the command whoever looks after the machine runs");
    expect(!kept.includes("Shell") && !kept.includes("Stand-in"), "and nothing about kinds that are not programs to be fetched");
    await owner.screenshot({ path: "out/54-machine-runtimes.png", fullPage: true });
    await keepOwner();

    console.log("a runtime that wants a code from its page: typed in from the session's page");
    await pam.goto(`${base}/tree`);
    await openNode(pam, /app$/, "Sessions");
    await pam.getByRole("button", { name: "New session" }).click();
    const dialog = pam.locator("dialog[open]");
    await field(dialog, "Name").fill("pam signs in");
    await field(dialog, "AI runtime").selectOption({ label: "Stand-in runtime (no AI)" });
    await dialog.getByRole("button", { name: "Start" }).click();
    await pam.waitForURL(/\/session\//, { timeout: 30000 });
    const asked = pam.getByTestId("sign-in");
    await asked.getByTestId("sign-in-link").waitFor({ timeout: 120000 });
    const href = await asked.getByTestId("sign-in-link").getAttribute("href");
    expect(href.startsWith("https://sign-in.invalid/oauth/authorize?"), "the page to open is the one the runtime printed");
    expect((await asked.getByTestId("sign-in-code").count()) === 0, "this one gives no code to enter there");
    await terminalShows(pam, "Paste code here if prompted");
    expect(!(await terminalText(pam)).includes("stand-in runtime"), "the runtime itself is not started before its person has signed in");
    const code = field(asked, "The code the page gives you");
    await code.fill("https://evil.example/oauth/authorize?not-the-code");
    await asked.getByRole("button", { name: "Send" }).click();
    await terminalShows(pam, "That doesn't look like the full code");
    await asked.getByText("Typed in. The terminal below says whether it was taken.").waitFor();
    // (Longer than the machine takes to read the screen again.)
    await pam.waitForTimeout(6000);
    expect((await asked.getByTestId("sign-in-link").getAttribute("href")) === href,
      "a code that was not it — a link to somewhere else — changes nothing: still waiting, still the runtime's own page");
    await pam.screenshot({ path: "out/54-sign-in-code.png", fullPage: true });
    await code.fill("fake-code#from-the-page");
    await asked.getByRole("button", { name: "Send" }).click();
    await asked.waitFor({ state: "detached", timeout: 60000 });
    await terminalShows(pam, "stand-in runtime");
    await pam.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 30000 });
    expect(true, "the code typed into the page's field reached the runtime through the session's terminal, and the runtime started");
    // (Stopped again: a person has only so many sessions running at once,
    // and the steps that follow start more of pam's.)
    await pam.getByRole("button", { name: "Stop", exact: true }).click();
    await pam.locator("dialog[open]").getByRole("button", { name: "Stop", exact: true }).click();
    await pam.locator("h1 .badge", { hasText: "stopped" }).waitFor({ timeout: 30000 });
    expect(errors.length === 0, `no page error: ${errors.join("; ")}`);
    await save();
  } else if (phase === "batch") {
    // The same thing on two nodes: the first alone, the other once
    // whoever asked has looked and says to go on.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/approvals`);
    await owner.getByRole("link", { name: "Do the same thing to several nodes…" }).click();
    const form = owner.getByTestId("batch-new");
    await form.waitFor();
    for (const name of ["dev-1", "shop"]) await form.getByTestId("batch-nodes").getByRole("checkbox", { name, exact: true }).check();
    await form.getByText("First, alone: dev-1. Then: shop.").waitFor();
    await form.getByTestId("batch-command").fill(["sh", "-c", "echo done >> /srv/app/batch.log"].join("\n"));
    await field(form, "What it is for").fill("the same line on both");
    await form.getByRole("button", { name: "Do the first one" }).click();
    const batch = owner.getByTestId("batch").first();
    await batch.locator("h2 .badge", { hasText: "waits for you" }).waitFor({ timeout: 90000 });
    const rows = batch.getByTestId("batch-members").locator("tr");
    expect((await rows.nth(0).innerText()).includes("done") && (await rows.nth(1).innerText()).includes("waiting"),
      "the first node is done and the second has not been touched: the batch waits to be gone on with");
    await owner.screenshot({ path: "out/55-batch-waits.png", fullPage: true });
    await batch.getByRole("button", { name: "Go on with the rest" }).click();
    await batch.locator("h2 .badge", { hasText: "done" }).waitFor({ timeout: 90000 });
    expect((await rows.nth(1).innerText()).includes("done"), "gone on with, the second node was done too — an operation of its own on its own node");
    await save();
  } else if (phase === "windows") {
    // A period in which nothing is deployed: it holds for whoever set it too.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree a").filter({ hasText: /shop$/ }).first().click();
    await owner.getByRole("heading", { name: /^shop\b/ }).waitFor();
    await owner.getByRole("link", { name: "Deploy", exact: true }).click();
    const windows = owner.getByTestId("deploy-windows");
    await windows.getByText("Nothing is set: a deployment may be started at any time.").waitFor({ timeout: 30000 });
    await windows.getByText("Say when deployments happen").click();
    const local = (hours) => owner.evaluate((ahead) => {
      const at = new Date(Date.now() + ahead * 3600 * 1000);
      const two = (n) => String(n).padStart(2, "0");
      return `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}T${two(at.getHours())}:${two(at.getMinutes())}`;
    }, hours);
    await windows.getByTestId("window-from").fill(await local(-1));
    await windows.getByTestId("window-to").fill(await local(24));
    await field(windows, "Why").fill("the sale");
    await windows.getByRole("button", { name: "Set it" }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("deploy-held"));
    expect((await owner.getByTestId("deploy-held").innerText()).includes("Nothing is deployed on shop and below until"), "the node says that nothing is deployed there, and until when");
    const deployForm = owner.locator("section.card", { hasText: "Live now:" });
    const before = await owner.getByTestId("live-version").innerText();
    await field(deployForm, "Version").fill("2.0");
    await deployForm.getByRole("button", { name: "Deploy", exact: true }).click();
    await deployForm.getByText("Deployments are held back here right now.").waitFor({ timeout: 30000 });
    expect((await owner.getByTestId("live-version").innerText()) === before, "a deployment is refused — for the project's owner, who set the period, too");
    await owner.screenshot({ path: "out/56-deployments-held.png", fullPage: true });
    await windows.getByRole("button", { name: "Take back" }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Take back" }).click();
    await confirmIfAsked(owner, secret, windows.getByText("Nothing is set: a deployment may be started at any time."));
    await deployForm.getByRole("button", { name: "Deploy", exact: true }).click();
    await owner.getByTestId("live-version").getByText("2.0").waitFor({ timeout: 120000 });
    expect(true, "taken back by who set it, the deployment goes through");
    await save();
  } else if (phase === "review") {
    // A delivery sent back with a remark; its owner has their own AI told
    // what the review asked for — and nobody else can.
    const { page: owner, save } = await ownerPage(browser);
    const { page: pam, save: keepPam } = await memberPage(browser, "pam");
    await pam.goto(`${base}/tree`);
    await openNode(pam, /app$/, "Sessions");
    await pam.getByRole("button", { name: "New session" }).click();
    const starting = pam.locator("dialog[open]");
    await field(starting, "Name").fill("pam's work for review");
    await field(starting, "AI runtime").selectOption({ label: "Stand-in runtime (no AI)" });
    await starting.getByRole("button", { name: "Start" }).click();
    await pam.waitForURL(/\/session\//, { timeout: 30000 });
    const session = pam.url();
    await terminalShows(pam, "stand-in runtime", 120000);
    await pam.locator("h1 .badge", { hasText: "waiting for input" }).waitFor({ timeout: 30000 });
    await terminalShows(pam, ">");
    await typeIn(pam, "write review.txt first try && describe feature Something to review");
    await terminalShows(pam, "wrote review.txt");
    await pam.getByTestId("turn-row").filter({ hasText: "Something to review" }).waitFor({ timeout: 60000 });
    await pam.getByRole("button", { name: "Deliver…" }).click();
    const deliver = pam.locator("dialog[open]");
    await field(deliver, "What is being delivered").fill("A file to review");
    await deliver.getByRole("button", { name: "Submit" }).click();
    await pam.getByRole("link", { name: "A file to review" }).click();
    await pam.locator("h1 .badge", { hasText: "waiting for approval" }).waitFor({ timeout: 180000 });
    const delivery = pam.url();

    console.log("a reviewer remarks on a line, and sends it back");
    await owner.goto(delivery);
    const review = owner.getByTestId("review");
    await field(review, "About").selectOption("review.txt");
    await field(review, "Line").fill("1");
    await review.getByTestId("remark-body").fill("Call it the second try.");
    await review.getByRole("button", { name: "Add the remark" }).click();
    await review.getByTestId("remarks").getByText("Call it the second try.").waitFor({ timeout: 30000 });
    expect((await review.getByRole("button", { name: /Show what my AI would be told/ }).count()) === 0, "the reviewer is not offered to have someone else's AI told anything");
    await owner.getByRole("button", { name: "Send back" }).click();
    const sending = owner.locator("dialog[open]");
    await field(sending, "Why not").fill("nearly");
    await sending.getByRole("button", { name: "Send back" }).click();
    await owner.locator("h1 .badge", { hasText: "sent back" }).waitFor({ timeout: 30000 });

    console.log("its owner reads the instruction, and sends it to their own AI");
    await pam.goto(delivery);
    const mine = pam.getByTestId("review");
    await mine.getByText("This delivery was sent back.").waitFor({ timeout: 30000 });
    await mine.getByRole("button", { name: "Show what my AI would be told", exact: true }).click();
    const words = mine.locator("blockquote.instruction");
    await words.waitFor();
    const text = await words.innerText();
    expect(text.includes('The delivery "A file to review" was sent back by olivia') && text.includes("on review.txt, line 1") && text.includes("Call it the second try."),
      "she is shown, word for word, what would be typed into her session — the reviewer's remark in it, marked as the reviewer's");
    await pam.screenshot({ path: "out/57-review-back.png", fullPage: true });
    await mine.getByRole("button", { name: "Tell my AI" }).click();
    await mine.getByText("Typed into your session.").waitFor({ timeout: 60000 });
    await pam.goto(session);
    await terminalShows(pam, 'The delivery "A file to review" was sent back by olivia', 60000);
    expect(true, "by her word it was typed into her session, as an instruction to her AI");
    await keepPam();
    await save();
  } else if (phase === "task") {
    // A task that runs by itself: an identity nobody is behind, granted
    // what it needs like anyone, an AI told one thing and stopped.
    const { page: owner, secret, save } = await ownerPage(browser);
    console.log("a service identity");
    await owner.goto(`${base}/admin/services`);
    await owner.getByText("There is none.").waitFor();
    const making = owner.locator("section.card", { hasText: "Make a service identity" });
    await field(making, "Username").fill("nightly");
    await field(making, "What it is for").fill("Nightly checks");
    await making.getByRole("button", { name: "Make it" }).click();
    await confirmIfAsked(owner, secret, owner.getByTestId("services").locator("tr", { hasText: "nightly" }));
    expect(true, "an account nobody is behind: it has nothing to sign in with");

    console.log("granted what the task needs, like anyone");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("Demo project").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    const who = await owner.getByLabel("Who").locator("option", { hasText: "(nightly)" }).getAttribute("value");
    for (const capability of ["view", "session.manage"]) {
      await owner.getByLabel("Who").selectOption(who);
      await owner.getByLabel("Capability").selectOption(capability);
      await owner.getByLabel("Reason").fill(`the nightly task: ${capability}`);
      await owner.getByRole("button", { name: "Add a grant" }).click();
      await confirmIfAsked(owner, secret, owner.locator("tr", { hasText: `the nightly task: ${capability}` }));
    }

    console.log("a task on the repository, run now");
    await openNode(owner, /app$/, "Sessions");
    const tasks = owner.getByTestId("tasks");
    await tasks.getByRole("button", { name: "Define a task" }).click();
    const editor = owner.locator("dialog[open]");
    await field(editor, "Name").fill("look around");
    await editor.getByTestId("task-prompt").fill("write nightly.txt nothing odd && describe investigation Nightly look");
    await field(editor, "On the machine").selectOption({ label: "dev-1" });
    await field(editor, "AI runtime").selectOption({ label: "Stand-in runtime (no AI)" });
    await field(editor, "Every so many minutes").fill("1440");
    await editor.getByRole("button", { name: "Save" }).click();
    const task = tasks.getByTestId("task").filter({ hasText: "look around" });
    await confirmIfAsked(owner, secret, task);
    expect((await task.innerText()).includes("as nightly, on dev-1") && (await task.innerText()).includes("every 1440 minutes"), "the task says as whom it runs, where and when");
    await task.getByRole("button", { name: "Run now" }).click();
    const ran = task.getByTestId("task-runs").locator("tr").first();
    await ran.locator(".badge", { hasText: "done" }).waitFor({ timeout: 240000 });
    expect((await ran.innerText()).includes("by hand"), "its run started a session as nightly, told the AI the task's words, and stopped it when it was done");
    await owner.screenshot({ path: "out/58-task.png", fullPage: true });
    await ran.getByRole("link", { name: "what it did" }).click();
    await owner.getByTestId("turn-prompt").filter({ hasText: "write nightly.txt nothing odd" }).waitFor({ timeout: 30000 });
    expect((await owner.getByTestId("turn-prompt").innerText()).includes("Nobody is at this terminal"), "the turn it came to is on the timeline like any other, with what it was told");
    await save();
  } else if (phase === "servers") {
    // Two servers, one client: the list of servers travels along, each
    // server keeps its own sign-in, and nothing of one is shown at the other.
    const baseB = process.env.BASE_B;
    const { page: owner, save } = await ownerPage(browser);
    const errors = [];
    owner.on("pageerror", (error) => errors.push(String(error)));

    console.log("the console can be installed as an app");
    const manifest = await owner.request.get(`${base}/manifest.webmanifest`);
    const described = await manifest.json();
    expect(manifest.ok() && described.name === "PilotTree" && described.display === "standalone" && described.icons.length >= 3,
      "the console says how it is installed as an app of its own");
    for (const icon of described.icons) {
      const fetched = await owner.request.get(`${base}${icon.src}`);
      if (!fetched.ok() || !String(fetched.headers()["content-type"]).startsWith("image/")) throw new Error(`the icon ${icon.src} is not there`);
    }
    await owner.goto(base);
    expect((await owner.locator('link[rel="manifest"]').getAttribute("href")) === "/manifest.webmanifest", "and its pages point at that");

    console.log("another server is added to the list, and gone to");
    const servers = owner.getByTestId("servers");
    await servers.selectOption({ label: "Other servers…" });
    let dialog = owner.locator("dialog[open]");
    await field(dialog, "Address").fill("javascript:alert(1)");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await dialog.getByText("That is not the address of another server.").waitFor();
    await field(dialog, "Address").fill(baseB);
    await field(dialog, "Name \\(yours to choose\\)").fill("Second");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await dialog.getByTestId("servers-list").getByRole("link", { name: "Second" }).waitFor();
    await owner.screenshot({ path: "out/49-servers.png" });
    await dialog.getByRole("button", { name: "Close" }).click();
    await servers.selectOption({ label: "Second" });
    await owner.waitForURL(`${baseB}/**`);

    console.log("the second server: not set up yet, and told where one came from");
    const offered = owner.locator("dialog[open]", { hasText: "Keep these servers in the list?" });
    await offered.waitFor();
    expect((await offered.getByTestId("servers-offered").innerText()).includes("http://server:8080"), "arriving, one is asked before the list that came along is kept");
    await offered.getByRole("button", { name: "Keep them" }).click();
    expect(!owner.url().includes("#"), "what came along with the address is gone from it");
    await owner.getByRole("heading", { name: "Set up PilotTree" }).waitFor();
    await owner.getByLabel("Setup code").fill(process.env.SETUP_CODE_B);
    await owner.getByLabel("Project name").fill("Second project");
    await owner.getByLabel("Username").fill("sam");
    await owner.getByLabel("Name", { exact: true }).fill("Sam Second");
    await owner.getByLabel("Password").fill(PASSWORD);
    await owner.getByRole("button", { name: "Continue" }).click();
    await owner.getByRole("heading", { name: "Set up your second step" }).waitFor();
    await enroll(owner);
    await owner.getByRole("heading", { name: "My page", exact: true }).waitFor();
    await owner.getByRole("link", { name: "Tree", exact: true }).click();
    await owner.getByRole("heading", { name: "Second project" }).waitFor();
    expect(!(await owner.locator(".tree").innerText()).includes("Demo project"), "the second server is a project of its own: nothing of the first is in it");

    console.log("and back");
    await owner.getByTestId("servers").selectOption({ label: "server:8080" });
    await owner.waitForURL(`${base}/**`);
    await owner.getByRole("heading", { name: "My page", exact: true }).waitFor();
    expect((await owner.locator("dialog[open]").count()) === 0, "back at the first server nothing is asked: it knows the second already");
    await owner.getByRole("link", { name: "Tree", exact: true }).click();
    await owner.getByRole("heading", { name: "Demo project" }).waitFor();
    expect(true, "one is still signed in there as olivia, and it shows the first project");
    await owner.getByTestId("servers").selectOption({ label: "Second" });
    await owner.waitForURL(`${baseB}/**`);
    await owner.getByRole("heading", { name: "My page", exact: true }).waitFor();
    const me = await (await owner.request.get(`${baseB}/api/v1/me`)).json();
    expect(me.username === "sam", "and at the second as sam, without signing in again: the same client, two servers");
    // A phone, at the second server: its list of servers is there too.
    const phone = await browser.newContext({ viewport: { width: 390, height: 780 }, locale: "en-US", storageState: await owner.context().storageState() });
    const small = await phone.newPage();
    await small.goto(`${baseB}/`);
    await small.getByRole("heading", { name: "My page", exact: true }).waitFor();
    const overflow = await small.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow <= 2, "the console fits a phone's screen with the list of servers in it");
    await small.screenshot({ path: "out/50-phone.png", fullPage: true });
    await owner.goto(base);
    await owner.getByRole("heading", { name: "My page", exact: true }).waitFor();
    expect(errors.length === 0, `no errors in the page (${errors.join("; ")})`);
    await save();
  } else if (phase === "server-update-none") {
    // Nobody on the server's host has said that the console may ask it for
    // anything: the console says which version runs, and how that is done.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/admin/health`);
    const card = owner.getByTestId("server-version");
    await card.getByText(`This server runs ${process.env.OLDER}.`).waitFor();
    await card.getByTestId("update-enable").getByText("sudo sh update/update.sh enable").waitFor();
    expect((await card.getByRole("button", { name: /Check|Update/ }).count()) === 0, "until the host is told to answer, the console offers to ask it nothing — and says what to run there");
    await save();
  } else if (phase === "server-update-check") {
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/admin/health`);
    const card = owner.getByTestId("server-version");
    await card.getByText("It is the only thing PilotTree ever asks of anyone outside.").waitFor();
    expect((await card.getByTestId("update-newest").count()) === 0, "nothing is said of a newest release before anyone asked");
    await card.getByRole("button", { name: "Check for a newer release" }).click();
    await card.getByText("That is the newest release.").waitFor({ timeout: 60000 });
    await card.getByRole("button", { name: "Check again" }).waitFor();
    expect((await card.getByRole("button", { name: /^Update to/ }).count()) === 0, `asked, the host says ${process.env.OLDER} is the newest release: there is nothing to update to`);
    await owner.goto(`${base}/admin/events`);
    await owner.getByText("The server's host was asked which release is the newest").first().waitFor();
    expect(true, "that it was asked is on record");
    await save();
  } else if (phase === "server-update-forged") {
    // A newer release is where releases are published — signed with a key
    // that is not this installation's.
    const { page: owner, save } = await ownerPage(browser);
    await owner.goto(`${base}/admin/health`);
    const card = owner.getByTestId("server-version");
    await card.getByRole("button", { name: "Check again" }).click();
    await card.getByTestId("update-failed").getByText("not signed with this installation's release key").waitFor({ timeout: 60000 });
    expect(!(await card.innerText()).includes(process.env.NEWER), "a release signed with another key is not so much as named");
    expect((await card.getByRole("button", { name: /^Update to/ }).count()) === 0, "and cannot be asked for");
    await owner.screenshot({ path: "out/15-update-forged.png", fullPage: true });
    await save();
  } else if (phase === "server-update") {
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/admin/health`);
    let card = owner.getByTestId("server-version");
    await card.getByRole("button", { name: "Check again" }).click();
    await card.getByTestId("update-newest").getByText(`${process.env.NEWER} is out.`).waitFor({ timeout: 60000 });
    expect(true, `asked again, the host found ${process.env.NEWER}, signed with the release key`);
    await owner.screenshot({ path: "out/15-update-out.png", fullPage: true });
    await card.getByRole("button", { name: `Update to ${process.env.NEWER}` }).click();
    const sure = owner.locator("dialog[open]");
    await sure.getByText("puts back what runs now if the new one does not come up").waitFor();
    await sure.getByRole("button", { name: `Update to ${process.env.NEWER}` }).click();
    await confirmIfAsked(owner, secret, card.getByTestId("update-state").or(card.getByTestId("update-asked")).or(card.getByTestId("update-reload")).first());
    await owner.screenshot({ path: "out/15-updating.png", fullPage: true });
    // The host fetches it, checks it, replaces the server. The page waits
    // through the server being away.
    await card.getByTestId("update-reload").waitFor({ timeout: 420000 });
    expect((await card.getByTestId("update-reload").innerText()).includes(`The server is now ${process.env.NEWER}`), "the page stayed through the server being replaced, and says the server is a newer one now");
    await card.getByRole("button", { name: "Reload" }).click();
    card = owner.getByTestId("server-version");
    await card.getByText(`This server runs ${process.env.NEWER}.`).waitFor();
    await card.getByTestId("update-done").getByText(`Updated from ${process.env.OLDER}.`).waitFor();
    await card.getByText("That is the newest release.").waitFor();
    expect(true, `the console is ${process.env.NEWER}'s, the owner is still signed in, and it says where it came from`);
    await owner.screenshot({ path: "out/15-updated.png", fullPage: true });
    await owner.goto(`${base}/admin/events`);
    await owner.getByText("The server's host was asked to install the newest release").first().waitFor();
    expect(true, "who asked for the update is on record");
    await owner.goto(`${base}/tree`);
    for (const machine of ["web-1", "db-1", "dev-1"]) {
      await owner.locator(".tree a", { hasText: machine }).locator(".dot.agent-online").waitFor({ timeout: 90000 });
    }
    expect(true, "the agents are back with the newer server");
    await save();
  } else if (phase === "backup") {
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/admin/backups`);
    await owner.getByText("Backups are encrypted with the server's backup passphrase.").waitFor();
    await owner.getByRole("button", { name: "Back up now" }).click();
    const made = owner.locator("tr", { hasText: "by hand" });
    await confirmIfAsked(owner, secret, made);
    const name = await made.locator("code").innerText();
    expect(/^pilottree-manual-\d{8}T\d{6}Z\.tar\.gz\.age$/.test(name), "a backup was made from the console");
    writeFileSync("out/backup-name.txt", name);
    await owner.screenshot({ path: "out/13-backups.png", fullPage: true });
    await save();
  } else if (phase === "restored") {
    // A clean host, restored from the backup: nobody is signed in, and
    // everything else is as it was.
    const { page: owner, secret, save } = await ownerPage(browser);
    await owner.goto(`${base}/tree`);
    await signIn(owner, secret);
    await owner.getByRole("heading", { name: "Demo project" }).waitFor();
    expect(true, "the owner signs in with the password and the authenticator app she had");
    for (const machine of ["team", "web-1", "db-1", "dev-1", "app"]) {
      await owner.locator(".tree a", { hasText: machine }).waitFor();
    }
    expect(true, "the tree is as it was");
    for (const machine of ["web-1", "db-1", "dev-1"]) {
      await owner.locator(".tree a", { hasText: machine }).locator(".dot.agent-online").waitFor({ timeout: 90000 });
    }
    expect(true, "the agents reconnected to the restored server without enrolling again");
    // The session that was running when the backup was made is the restored
    // server's too, and its terminal opens.
    const sessions = JSON.parse(readFileSync("out/sessions.json", "utf8"));
    await owner.goto(`${base}/session/${sessions.olivia}`);
    await owner.locator(".badge", { hasText: /waiting for input|working/ }).waitFor({ timeout: 90000 });
    await terminalShows(owner, "stand-in runtime");
    await typeIn(owner, "after the restore");
    await terminalShows(owner, "you said: after the restore");
    expect(true, "a session that ran through the loss of the server is still its owner's, and its terminal opens");
    await owner.goto(`${base}/tree`);
    await owner.locator(".tree").getByText("team").click();
    await owner.getByRole("link", { name: "Permissions" }).click();
    await owner.locator("tr", { hasText: "on call this week" }).waitFor();
    expect(true, "the grant made before the backup is there");
    await owner.goto(`${base}/admin/events`);
    await owner.getByText("The server was restored from a backup").waitFor();
    expect(true, "and the restore itself is on record");
    await owner.screenshot({ path: "out/14-restored.png", fullPage: true });
    await save();
  }
  console.log(`phase ${phase} passed`);
} catch (error) {
  // What every page showed when it went wrong: a picture of each, and the
  // words of whatever dialog or error was open — the reason is usually there.
  let n = 0;
  for (const context of browser.contexts()) {
    for (const page of context.pages()) {
      n += 1;
      const picture = `out/failed-${phase}-${n}.png`;
      await page.screenshot({ path: picture, fullPage: true }).catch(() => {});
      const said = await page
        .locator("dialog[open], [role=alert], .error")
        .allInnerTexts()
        .catch(() => []);
      console.log(`when it failed, ${picture} was at ${page.url()}${said.length ? `, saying: ${said.join(" | ").replace(/\s+/g, " ").slice(0, 600)}` : ""}`);
    }
  }
  if (refusals.length) console.log(`the last the server refused or failed:\n  ${refusals.slice(-15).join("\n  ")}`);
  throw error;
} finally {
  await browser.close();
}
