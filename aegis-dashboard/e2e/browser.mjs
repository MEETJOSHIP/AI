// End-to-end browser test: drives headless Chrome/Edge over the DevTools protocol through the
// running dashboard and API, as a user would. Needs Node 22+ (global WebSocket) and a seeded DB.
//
//   E2E_BASE_URL   dashboard URL               (default http://localhost:5173)
//   E2E_EMAIL      seeded admin email          (default admin@example.com)
//   E2E_PASSWORD   seeded admin password       (required; the SEED_PASSWORD used for `manage seed`)
//   E2E_API_URL    API URL the dashboard calls (default http://localhost:8000)
//   CHROME_PATH    browser binary              (default: first Chrome/Edge/Chromium found)
//   E2E_ARTIFACTS  screenshot folder           (default ../e2e-artifacts)
//
//   node e2e/browser.mjs
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const BASE = (process.env.E2E_BASE_URL || "http://localhost:5173").replace(/\/$/, "");
const EMAIL = process.env.E2E_EMAIL || "admin@example.com";
const PASSWORD = process.env.E2E_PASSWORD || process.env.SEED_PASSWORD;
const ARTIFACTS = resolve(process.env.E2E_ARTIFACTS || join(import.meta.dirname, "..", "..", "e2e-artifacts"));
const API_URL = new URL(process.env.E2E_API_URL || "http://localhost:8000");
const PORT = 9300 + Math.floor(Math.random() * 600);

if (!PASSWORD) {
  console.error("Set E2E_PASSWORD to the seeded admin's password.");
  process.exit(2);
}

const BROWSERS = [
  process.env.CHROME_PATH,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser",
].filter(Boolean);
const browserPath = BROWSERS.find((p) => existsSync(p));
if (!browserPath) {
  console.error("No Chrome, Edge or Chromium found. Set CHROME_PATH.");
  process.exit(2);
}

mkdirSync(ARTIFACTS, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), "aegis-e2e-"));
const browser = spawn(browserPath, [
  "--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, "--window-size=1440,1000",
  "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--no-sandbox", "about:blank",
], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target;
for (let i = 0; i < 60 && !target; i++) {
  await sleep(250);
  try {
    const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    target = list.find((t) => t.type === "page");
  } catch { /* browser still starting */ }
}
if (!target) {
  console.error(`Could not start ${browserPath}`);
  browser.kill();
  process.exit(1);
}

// Never hang a CI job: give up after 8 minutes.
const watchdog = setTimeout(() => {
  console.log("FAIL watchdog: the run took longer than 8 minutes");
  browser.kill();
  process.exit(1);
}, 8 * 60 * 1000);

// ------------------------------------------------------------------ CDP plumbing
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let seq = 0;
const pending = new Map();
let problems = [];
let currentPage = "start";
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
    return;
  }
  if (msg.method === "Page.javascriptDialogOpening") {
    // Accept confirm() prompts (delete / remove) the way a user clicking OK would.
    ws.send(JSON.stringify({ id: ++seq, method: "Page.handleJavaScriptDialog", params: { accept: true } }));
    return;
  }
  if (msg.method === "Runtime.exceptionThrown") {
    const d = msg.params.exceptionDetails;
    problems.push(`[${currentPage}] exception: ${d.exception?.description ?? d.text}`);
  } else if (msg.method === "Runtime.consoleAPICalled" && ["error", "assert"].includes(msg.params.type)) {
    problems.push(`[${currentPage}] console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(" ").slice(0, 300)}`);
  } else if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
    problems.push(`[${currentPage}] ${msg.params.entry.text} ${msg.params.entry.url ?? ""}`);
  }
});
const send = (method, params = {}) => new Promise((resolve_) => {
  const id = ++seq;
  pending.set(id, resolve_);
  ws.send(JSON.stringify({ id, method, params }));
});
const evaluate = async (expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error(`evaluate failed: ${r.result.exceptionDetails.exception?.description}`);
  return r.result?.result?.value;
};
const waitFor = async (expr, timeout = 10000) => {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      if (await evaluate(`Boolean(${expr})`)) return true;
    } catch { /* page navigating */ }
    await sleep(150);
  }
  return false;
};
const shot = async (name) => {
  const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  writeFileSync(join(ARTIFACTS, `${name}.png`), Buffer.from(r.result.data, "base64"));
};
const goto = async (path) => {
  currentPage = path;
  await send("Page.navigate", { url: BASE + path });
  await sleep(300);
  await waitFor("document.readyState === 'complete'");
};
// innerText applies CSS text-transform (uppercase labels), so match case-insensitively.
const bodyHas = (s) => `document.body.innerText.toLowerCase().includes(${JSON.stringify(s.toLowerCase())})`;
const text = () => evaluate("document.body.innerText");
const setInput = (selector, value) => evaluate(`(() => {
  const el = document.querySelector(${JSON.stringify(selector)});
  if (!el) return false;
  const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, ${JSON.stringify(value)});
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  return true;
})()`);
const click = (selector, label = "") => evaluate(`(() => {
  const el = [...document.querySelectorAll(${JSON.stringify(selector)})]
    .find((b) => !b.disabled && b.innerText.trim().includes(${JSON.stringify(label)}));
  if (!el) return false;
  el.click();
  return true;
})()`);
const count = (selector) => evaluate(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
const results = [];
const check = (ok, label) => {
  results.push(`${ok ? "PASS" : "FAIL"} ${label}`);
  console.log(`${ok ? "PASS" : "FAIL"} ${label}`);
};
const expectErrors = (pattern) => { problems = problems.filter((p) => !pattern.test(p)); };

await send("Runtime.enable");
await send("Log.enable");
await send("Page.enable");
await send("Network.enable");
await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });

try {
  // ---------------------------------------------------------------- sign-in
  await goto("/soc");
  check(await waitFor("location.pathname === '/login'"), "protected route redirects to /login");

  await setInput("input[type=email]", EMAIL);
  await setInput("input[type=password]", "wrong-password");
  await click("button", "Sign In");
  check(await waitFor(bodyHas("Incorrect email or password")), "wrong password shows an error");
  expectErrors(/401/);

  await setInput("input[type=password]", PASSWORD);
  await click("button", "Sign In");
  check(await waitFor("location.pathname === '/soc'"), "login returns to the originally requested page");
  check(await evaluate("Object.keys(localStorage).length === 0 && Object.keys(sessionStorage).length === 0"),
    "no token kept in localStorage/sessionStorage");
  check(await evaluate("!document.cookie.includes('aegis_session')"), "session cookie is httpOnly (invisible to JS)");
  const cookies = (await send("Network.getAllCookies")).result.cookies;
  const session = cookies.find((c) => c.name === "aegis_session");
  check(session && session.httpOnly && session.sameSite === "Lax", "browser holds an httpOnly SameSite=Lax session cookie");

  await goto("/");
  await waitFor(bodyHas("Executive Command Center"));
  check(await waitFor(bodyHas("Log out")), "session survives a full page reload");

  // ---------------------------------------------------------------- every page renders
  const pages = [
    ["/", "Security Score", "dashboard"],
    ["/incidents", "New incident", "incidents"],
    ["/soc", "Alert queue", "soc"],
    ["/noc", "Monitored targets", "noc"],
    ["/cloud", "Security posture findings", "cloud"],
    ["/devsecops", "Repository", "devsecops"],
    ["/copilot", "Try asking", "copilot"],
    ["/twin", "Node details", "twin"],
    ["/analytics", "SOC alerts and security events", "analytics"],
    ["/reports", "Generate", "reports"],
    ["/simulator", "Phishing Campaign", "simulator"],
    ["/admin/users", "Sam Analyst", "admin-users"],
    ["/audit", "auth.login", "audit"],
  ];
  for (const [path, expected, name] of pages) {
    await goto(path);
    const ok = await waitFor(bodyHas(expected), 15000);
    await sleep(600); // let charts settle before the screenshot
    check(ok && !(await text()).toLowerCase().includes("try again"), `${path} renders ("${expected}")`);
    await shot(name);
  }
  check(await evaluate(`document.querySelector('a[href="/cloud"]') !== null`), "CloudOps link present");
  await goto("/cloud");
  check(await waitFor(bodyHas("Simulated")), "CloudOps is labelled Simulated");
  await goto("/soc");
  check(await waitFor(bodyHas("Live")) && !(await text()).toLowerCase().includes("simulated"), "SOC is labelled Live, not Simulated");

  // ---------------------------------------------------------------- navigation
  await goto("/");
  await waitFor("document.querySelector('nav[aria-label=Main]')");
  const adminNav = await count("nav[aria-label=Main] a");
  check(adminNav === 13, `admin sidebar has 13 links incl. Audit Log and User Management (got ${adminNav})`);
  check(await waitFor(bodyHas("Ada Admin")), "header shows the signed-in user");

  // ---------------------------------------------------------------- incidents: create, page, change, delete
  await goto("/incidents");
  await waitFor(bodyHas("New incident"));
  const title = `E2E incident ${Date.now()}`;
  await click("button", "New incident");
  await waitFor("document.querySelector('form input[maxlength=\"200\"]')");
  await setInput("form input[maxlength='200']", title);
  await setInput("form textarea", "Created by the browser test");
  await click("button", "Create incident");
  check(await waitFor(bodyHas(title)), "create incident through the form");
  check(await waitFor("/Showing 1–20 of \\d+/.test(document.body.innerText)"), "incident list is paged (20 per page)");
  await click("button", "Next");
  check(await waitFor("/Showing 21–\\d+ of \\d+/.test(document.body.innerText)"), "Next shows the second page");
  await click("button", "Prev");
  const deleteSel = `button[aria-label="Delete ${title}"]`;
  check(await waitFor(`document.querySelector(${JSON.stringify(deleteSel)})`), "Prev returns to the first page");

  await evaluate(`(() => {
    const row = [...document.querySelectorAll('button[aria-label^="Delete "]')].find((b) => b.getAttribute('aria-label') === ${JSON.stringify(`Delete ${title}`)}).closest('div');
    const s = row.querySelector('select[aria-label=Status]');
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, 'investigating');
    s.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  check(await waitFor(`[...document.querySelectorAll('button[aria-label="Delete ${title}"]')].some((b) => b.closest('div').querySelector('select[aria-label=Status]').value === 'investigating')`),
    "status change is saved");
  await setInput("select[aria-label='Filter by status']", "investigating");
  check(await waitFor(`${bodyHas(title)} && [...document.querySelectorAll('select[aria-label=Status]')].every((s) => s.value === 'investigating')`),
    "status filter shows only matching incidents");
  await evaluate(`setTimeout(() => document.querySelector('button[aria-label="Delete ${title}"]').click(), 0)`);
  check(await waitFor(`!${bodyHas(title)}`), "admin deletes the incident");
  await shot("incidents-after-actions");

  // ---------------------------------------------------------------- SOC: acknowledge an alert
  await goto("/soc");
  await waitFor(bodyHas("Alert queue"));
  const acks = await count("button[aria-label^='Acknowledge alert']");
  if (acks > 0) {
    await click("button[aria-label^='Acknowledge alert']");
    check(await waitFor(`document.querySelectorAll("button[aria-label^='Acknowledge alert']").length === ${acks - 1}`),
      "acknowledging an alert removes its Ack button");
  } else {
    check(true, "acknowledge alert (skipped: no open alerts)");
  }
  await shot("soc-after-ack");

  // ---------------------------------------------------------------- NOC: add and remove a target
  await goto("/noc");
  await waitFor("document.querySelector('input[aria-label=\"Target name\"]')");
  const targetName = `E2E check ${Date.now() % 100000}`;
  await setInput("input[aria-label='Target name']", targetName);
  await setInput("input[aria-label='Target host']", "127.0.0.1");
  await setInput("input[aria-label='Target port']", API_URL.port || "8000");
  await setInput("select[aria-label='Target zone']", "local");
  await click("button", "Add target");
  check(await waitFor(`${bodyHas(targetName)}`, 15000), "add a NOC target");
  check(await waitFor(`[...document.querySelectorAll('tr')].some((r) => r.innerText.includes(${JSON.stringify(targetName)}) && /up|degraded/i.test(r.innerText))`),
    "new target (the API itself) is reachable");
  await evaluate(`setTimeout(() => document.querySelector('button[aria-label="Remove ${targetName}"]').click(), 0)`);
  check(await waitFor(`!${bodyHas(targetName)}`), "remove the NOC target");

  // ---------------------------------------------------------------- DevSecOps: run a scan
  await goto("/devsecops");
  await waitFor(bodyHas("Run scan"));
  await click("button", "Run scan");
  check(await waitFor(`${bodyHas("Secrets in tracked files")} && !${bodyHas("Scanning...")}`, 120000), "DevSecOps scan completes and shows results");
  check(!(await text()).toLowerCase().includes("never"), "Last scan time is shown");
  await shot("devsecops-scan");

  // ---------------------------------------------------------------- Copilot
  await goto("/copilot");
  await waitFor(bodyHas("Try asking"));
  await waitFor("document.querySelectorAll('aside button, .flex.flex-col.gap-2 > button').length > 0");
  const bubbles = () => count("[aria-live=polite] > div.flex");
  const before = await bubbles();
  await setInput("input[aria-label=Question]", "How many open incidents are there?");
  await evaluate("document.querySelector('button[aria-label=Send]').click()");
  check(await waitFor(`document.querySelectorAll('[aria-live=polite] > div.flex').length >= ${before + 2}`, 90000), "copilot answers a typed question");
  check(await waitFor("/rule-based|claude/i.test(document.querySelector('[aria-live=polite]').innerText)"), "answer is labelled with the engine that wrote it");
  await shot("copilot");

  // ---------------------------------------------------------------- simulator, reports, twin
  await goto("/simulator");
  await waitFor(bodyHas("Ransomware Outbreak"));
  await click("button", "Ransomware Outbreak");
  await click("button", "Run simulation");
  check(await waitFor(bodyHas("Kill chain: Ransomware Outbreak")), "attack simulation runs");

  await goto("/reports");
  await waitFor("[...document.querySelectorAll('button')].some((b) => b.innerText.trim() === 'Generate')");
  await click("button", "Generate");
  check(await waitFor(bodyHas("Generated")), "report generates");
  await shot("report");

  await goto("/twin");
  await waitFor("document.querySelectorAll('g[role=button]').length > 1");
  await evaluate("document.querySelectorAll('g[role=button]')[1].dispatchEvent(new MouseEvent('click', { bubbles: true }))");
  check(await waitFor(`${bodyHas("Address")} && ${bodyHas("Latency")}`), "selecting a twin node shows address and latency");
  await shot("twin-selected");

  // ---------------------------------------------------------------- admin: role change (and revert)
  await goto("/admin/users");
  await waitFor("document.querySelector('select[aria-label=\"Role for Sam Analyst\"]')");
  await setInput("select[aria-label='Role for Sam Analyst']", "manager");
  check(await waitFor(bodyHas("Sam Analyst is now Manager")), "admin changes a user's role");
  await setInput("select[aria-label='Role for Sam Analyst']", "soc_analyst");
  await waitFor(bodyHas("Sam Analyst is now SOC Analyst"));
  await goto("/audit");
  check(await waitFor(bodyHas("user.role_changed")), "role change appears in the audit log");

  // ---------------------------------------------------------------- mobile layout
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  await goto("/");
  await waitFor(bodyHas("Executive Command Center"));
  await sleep(800);
  await shot("mobile-dashboard");
  await evaluate("document.querySelector('button[aria-label=\"Open menu\"]').click()");
  check(await waitFor("document.querySelectorAll('nav[aria-label=Main] a').length > 0"), "mobile menu opens");
  const overflow = await evaluate("document.documentElement.scrollWidth - window.innerWidth");
  check(overflow <= 1, `no horizontal overflow on mobile (${overflow}px)`);
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });

  // ---------------------------------------------------------------- logout ends the server session
  await goto("/");
  await waitFor(bodyHas("Log out"));
  await click("button", "Log out");
  check(await waitFor("location.pathname === '/login'"), "logout returns to the login page");
  const meStatus = await evaluate(`(async () => (await fetch(${JSON.stringify(API_URL.origin)} + '/api/auth/me', { credentials: 'include' })).status)()`);
  check(meStatus === 401, `after logout the API rejects the browser (/me -> ${meStatus})`);
  expectErrors(/401/);

  // ---------------------------------------------------------------- forged cookie is rejected
  await send("Network.setCookie", { name: "aegis_session", value: "forged.token.value", domain: API_URL.hostname, path: "/", httpOnly: true });
  await goto("/noc");
  check(await waitFor("location.pathname === '/login'", 10000), "forged session cookie is rejected");
  expectErrors(/401/);

  // ---------------------------------------------------------------- self-registration: least privilege
  await goto("/register");
  await sleep(500);
  expectErrors(/api\/auth\/me/); // the guest page's session check is expected to get 401
  await waitFor("document.querySelector('input[type=text]')");
  await setInput("input[type=text]", "Nina New");
  await setInput("input[type=email]", `e2e-${Date.now()}@example.com`);
  await setInput("input[type=password]", "password123");
  await click("button", "Create Account");
  check(await waitFor(`location.pathname === '/' && ${bodyHas("Nina New")}`, 15000), "registration signs in and lands on the dashboard");
  const navNew = await count("nav[aria-label=Main] a");
  check(navNew === 11, `analyst sidebar hides Audit Log and User Management (got ${navNew})`);
  await goto("/admin/users");
  check(await waitFor("location.pathname === '/'"), "analyst is sent away from /admin/users");
  await goto("/audit");
  check(await waitFor("location.pathname === '/'"), "analyst is sent away from /audit");
  await goto("/incidents");
  await waitFor(bodyHas("New incident"));
  await sleep(500);
  check((await count("button[aria-label^='Delete ']")) === 0, "analyst sees no delete buttons");
  await goto("/noc");
  await waitFor(bodyHas("Monitored targets"));
  check((await count("input[aria-label='Target name']")) === 0, "analyst cannot add NOC targets");
} catch (err) {
  check(false, `test crashed: ${err.stack ?? err}`);
}

const failed = results.filter((r) => r.startsWith("FAIL"));
console.log(`\n${results.length - failed.length}/${results.length} checks passed. Screenshots: ${ARTIFACTS}`);
console.log(problems.length ? `\nBROWSER PROBLEMS (${problems.length}):\n${problems.join("\n")}` : "No unexpected browser console errors or exceptions.");
clearTimeout(watchdog);
ws.close();
browser.kill();
await sleep(500);
try { rmSync(profile, { recursive: true, force: true }); } catch { /* profile still locked on Windows */ }
process.exit(failed.length || problems.length ? 1 : 0);
