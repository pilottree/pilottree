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

/** The row of an agent on Administration → Agents. */
async function agentRow(page, name) {
  await page.goto(`${base}/admin/agents`);
  const row = page.locator("tr", { has: page.getByRole("link", { name, exact: true }) });
  await row.waitFor();
  return row;
}

const browser = await chromium.launch();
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

    console.log("the tree");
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
    await owner.getByRole("link", { name: "Administration" }).click();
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
    await mia.getByRole("heading", { name: "Demo project" }).waitFor();
    expect(!(await mia.getByRole("link", { name: "Administration" }).isVisible()), "a member has no administration");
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
    await exec.locator(".badge", { hasText: "allow" }).waitFor();
    expect((await exec.innerText()).includes("granted to Mia Member (mia) on team"), "the simulation names the grant that decided");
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
    await owner.goto(base);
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
    await owner.goto(base);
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
    await owner.goto(base);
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
    await owner.goto(base);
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
    let row = await agentRow(owner, "db-1");
    await row.getByText(`${process.env.BROKEN} available`).waitFor({ timeout: 60000 });
    await owner.getByRole("button", { name: "Update agents" }).click();
    await owner.locator("dialog[open]").getByRole("button", { name: "Update agents" }).click();
    row = owner.locator("tr", { has: owner.getByRole("link", { name: "db-1", exact: true }) });
    await confirmIfAsked(owner, secret, row.locator(".badge", { hasText: /updating|failed/ }).first());
    await row.locator(".badge", { hasText: "failed" }).waitFor({ timeout: 120000 });
    const text = await row.innerText();
    expect(text.includes("failed its own check"), "the agent says why it did not take the program");
    expect(text.includes("Online") && text.includes(process.env.NEWER), "and carries on with the version it had");
    await owner.screenshot({ path: "out/12-update-failed.png", fullPage: true });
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
    await owner.goto(base);
    await signIn(owner, secret);
    await owner.getByRole("heading", { name: "Demo project" }).waitFor();
    expect(true, "the owner signs in with the password and the authenticator app she had");
    for (const machine of ["team", "web-1", "db-1"]) {
      await owner.locator(".tree a", { hasText: machine }).waitFor();
    }
    expect(true, "the tree is as it was");
    for (const machine of ["web-1", "db-1"]) {
      await owner.locator(".tree a", { hasText: machine }).locator(".dot.agent-online").waitFor({ timeout: 90000 });
    }
    expect(true, "both agents reconnected to the restored server without enrolling again");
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
} finally {
  await browser.close();
}
