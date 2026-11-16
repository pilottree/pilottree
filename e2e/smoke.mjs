// One pass through the console in a real browser, against a real
// installation: first start, an invitation, a grant, the simulation, the
// identity confirmation, both languages, a phone-sized screen.
//
// Run by e2e/run.sh, in two phases with the server's idea of "recently
// confirmed" expired in between.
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
  }
  console.log(`phase ${phase} passed`);
} finally {
  await browser.close();
}
