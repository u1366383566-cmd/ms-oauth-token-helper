import "./env.js";
import { execFile } from "node:child_process";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { chromium, type BrowserContext, type Page, type Request } from "playwright-core";
import {
  type Account,
  type FailureType,
  type MicrosoftPageClassification,
  type TokenStateFile,
  buildAuthUrl,
  buildTokenRequestBody,
  classifyMicrosoftPageState,
  classifyTokenFailure,
  createPkcePair,
  formatTokenImportLine,
  formatTokenOutputLine,
  loginEntryWaitPolicy,
  microsoftVisibleInputSelector,
  nextRetryAt,
  normalizeEmail,
  passkeyPromptDismissPolicy,
  parseAccountLines,
  parseOAuthRedirect,
  readTokenStateText,
  selectAccountsToProcess,
  windowsPasskeyCancelButtonNames,
  windowsPasskeyPromptTitles,
} from "./ms-oauth-tokens-helpers.js";

// ── 配置 ──────────────────────────────────────────────
const CLIENT_ID = process.env.MS_CLIENT_ID;
const REDIRECT_URI = "http://localhost";
const SCOPE = "https://graph.microsoft.com/Mail.Read offline_access";
const TOKEN_ENDPOINT = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const AUTH_ENDPOINT = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const WORKSPACE_DIR = resolve(SCRIPT_DIR, "data");
const TOKENS_DIR = resolve(WORKSPACE_DIR, "tokens");
const DEFAULT_INPUT_FILE = resolve(WORKSPACE_DIR, "accounts.txt");
const OUTPUT_FILE = resolve(WORKSPACE_DIR, "tokens-out.txt");
const IMPORT_OUTPUT_FILE = resolve(WORKSPACE_DIR, "tokens-import.txt");
const ERROR_FILE = resolve(WORKSPACE_DIR, "errors.txt");
const STATE_FILE = resolve(WORKSPACE_DIR, "ms-token-state.json");
const EMAIL_INPUT_SELECTOR = microsoftVisibleInputSelector("loginfmt");
const PASSWORD_INPUT_SELECTOR = microsoftVisibleInputSelector("passwd");
const ACCOUNT_DELAY_MS = 3000;
const DEFAULT_COOLDOWN_MINUTES = 60;
const DEFAULT_MAX_ATTEMPTS = 2;
const DEFAULT_MAX_ATTEMPTS_PER_DAY = 1;
const execFileAsync = promisify(execFile);

interface CliOptions {
  inputFile: string;
  maxAccounts?: number;
  maxAttempts: number;
  maxAttemptsPerDay: number;
  retryFailed: boolean;
  cooldownMinutes: number;
  dryRun: boolean;
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {
    inputFile: DEFAULT_INPUT_FILE,
    maxAttempts: DEFAULT_MAX_ATTEMPTS,
    maxAttemptsPerDay: DEFAULT_MAX_ATTEMPTS_PER_DAY,
    retryFailed: false,
    cooldownMinutes: DEFAULT_COOLDOWN_MINUTES,
    dryRun: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const readValue = () => {
      const inline = arg.split("=")[1];
      if (inline !== undefined) return inline;
      i++;
      return argv[i];
    };

    if (arg === "--retry-failed") {
      options.retryFailed = true;
    } else if (arg === "--dry-run") {
      options.dryRun = true;
    } else if (arg === "--max-accounts" || arg.startsWith("--max-accounts=")) {
      const value = Number.parseInt(readValue(), 10);
      if (!Number.isFinite(value) || value < 1) {
        throw new Error("--max-accounts 必须是大于 0 的整数");
      }
      options.maxAccounts = value;
    } else if (arg === "--cooldown-minutes" || arg.startsWith("--cooldown-minutes=")) {
      const value = Number.parseInt(readValue(), 10);
      if (!Number.isFinite(value) || value < 1) {
        throw new Error("--cooldown-minutes 必须是大于 0 的整数");
      }
      options.cooldownMinutes = value;
    } else if (arg === "--max-attempts" || arg.startsWith("--max-attempts=")) {
      const value = Number.parseInt(readValue(), 10);
      if (!Number.isFinite(value) || value < 1) {
        throw new Error("--max-attempts 必须是大于 0 的整数");
      }
      options.maxAttempts = value;
    } else if (arg === "--max-attempts-per-day" || arg.startsWith("--max-attempts-per-day=")) {
      const value = Number.parseInt(readValue(), 10);
      if (!Number.isFinite(value) || value < 1) {
        throw new Error("--max-attempts-per-day 必须是大于 0 的整数");
      }
      options.maxAttemptsPerDay = value;
    } else if (arg.startsWith("--")) {
      throw new Error(`未知参数: ${arg}`);
    } else {
      options.inputFile = resolve(process.cwd(), arg);
    }
  }

  return options;
}

// ── 工具函数 ──────────────────────────────────────────
function readAccounts(path: string): Account[] {
  if (!existsSync(path)) {
    console.error(`输入文件不存在: ${path}`);
    process.exit(1);
  }
  return parseAccountLines(readFileSync(path, "utf8").split(/\r?\n/));
}

function readState(path: string): TokenStateFile {
  if (!existsSync(path)) return { accounts: {} };
  const { state, malformed } = readTokenStateText(readFileSync(path, "utf8"));
  if (malformed) {
    const backupPath = `${path}.malformed-${timestampForPath()}`;
    copyFileSync(path, backupPath);
    console.warn(`状态文件 JSON 损坏，已备份到 ${backupPath}，本次使用空状态继续。`);
  }
  return state;
}

function writeState(path: string, state: TokenStateFile): void {
  writeFileSync(path, JSON.stringify(state, null, 2) + "\n", "utf8");
}

function readDoneEmails(path: string): Set<string> {
  if (!existsSync(path)) return new Set();
  const lines = readFileSync(path, "utf8").split(/\r?\n/);
  return new Set(
    lines
      .map((l) => normalizeEmail(l.split("----")[0] ?? ""))
      .filter((e): e is string => !!e)
  );
}

function appendLine(path: string, line: string): void {
  appendFileSync(path, line + "\n", "utf8");
}

function ensureWorkspaceDir(): void {
  mkdirSync(WORKSPACE_DIR, { recursive: true });
  mkdirSync(TOKENS_DIR, { recursive: true });
}

function browserLaunchArgs(options: { allowAutomationMasking?: boolean } = {}) {
  const allowAutomationMasking = options.allowAutomationMasking ?? true;
  return [
    ...(allowAutomationMasking ? ["--disable-blink-features=AutomationControlled"] : []),
    "--disable-quic",
    "--disable-features=UseDnsHttpsSvcbAlpn,AutofillServerCommunication,PasswordManagerOnboarding,PasswordManagerRedesign,PasswordImport",
    "--disable-save-password-bubble",
    "--disable-single-click-autofill",
    "--disable-autofill-keyboard-accessory-view",
  ];
}

async function hardenBrowserContext(context: BrowserContext): Promise<void> {
  const page = await context.newPage();
  const client = await context.newCDPSession(page);
  await client.send("Runtime.evaluate", {
    expression: `
      try {
        chrome.settingsPrivate?.setPref?.('credentials_enable_service', false);
        chrome.settingsPrivate?.setPref?.('profile.password_manager_enabled', false);
        chrome.settingsPrivate?.setPref?.('autofill.profile_enabled', false);
        chrome.settingsPrivate?.setPref?.('autofill.credit_card_enabled', false);
      } catch (_) {}
    `,
    awaitPromise: false,
  }).catch(() => undefined);
  await page.close().catch(() => undefined);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function dismissWindowsPasskeyPrompt(): Promise<boolean> {
  if (process.platform !== "win32") return false;

  const termsJson = JSON.stringify(windowsPasskeyPromptTitles());
  const cancelNamesJson = JSON.stringify(windowsPasskeyCancelButtonNames());
  const script = [
    "$ErrorActionPreference = 'SilentlyContinue'",
    "Add-Type -AssemblyName UIAutomationClient",
    "Add-Type -AssemblyName UIAutomationTypes",
    `$terms = ConvertFrom-Json '${termsJson.replace(/'/g, "''")}'`,
    `$cancelNames = ConvertFrom-Json '${cancelNamesJson.replace(/'/g, "''")}'`,
    "$root = [System.Windows.Automation.AutomationElement]::RootElement",
    "$trueCondition = [System.Windows.Automation.Condition]::TrueCondition",
    "$buttonCondition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)",
    "$windows = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $trueCondition)",
    "foreach ($window in $windows) {",
    "  $matched = $false",
    "  foreach ($term in $terms) {",
    "    if ($window.Current.Name -like \"*$term*\") { $matched = $true; break }",
    "  }",
    "  if (-not $matched) {",
    "    $desc = $window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $trueCondition)",
    "    foreach ($node in $desc) {",
    "      foreach ($term in $terms) {",
    "        if ($node.Current.Name -like \"*$term*\") { $matched = $true; break }",
    "      }",
    "      if ($matched) { break }",
    "    }",
    "  }",
    "  if (-not $matched) { continue }",
    "  $buttons = $window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $buttonCondition)",
    "  foreach ($button in $buttons) {",
    "    foreach ($name in $cancelNames) {",
    "      if ($button.Current.Name -eq $name) {",
    "        $pattern = $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)",
    "        $pattern.Invoke()",
    "        Write-Output (\"clicked:\" + $name)",
    "        exit 0",
    "      }",
    "    }",
    "  }",
    "}",
    "exit 1",
  ].join("; ");

  try {
    await execFileAsync("powershell.exe", ["-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-Command", script], {
      timeout: 5_000,
      windowsHide: true,
    });
    return true;
  } catch {
    return false;
  }
}

async function dismissWindowsPasskeyPromptWithRetry(): Promise<boolean> {
  const policy = passkeyPromptDismissPolicy();
  const deadline = Date.now() + policy.maxMs;

  while (Date.now() < deadline) {
    if (await dismissWindowsPasskeyPrompt()) return true;
    await sleep(policy.pollMs);
  }

  return false;
}

function timestampForPath(date = new Date()): string {
  return date.toISOString().replace(/[:.]/g, "-");
}

/**
 * 用 page.keyboard.type 逐字符输入（真正的键盘事件），
 * 避免微软登录页只监听真实键盘事件时漏填。
 */
async function domFill(page: Page, selector: string, value: string): Promise<void> {
  const input = page.locator(selector).first();
  await input.waitFor({ state: "visible", timeout: 20_000 });
  await input.click({ timeout: 5_000 });
  await input.fill("");
  await page.keyboard.type(value, { delay: 30 });
  await page.waitForFunction(
    ({ selector: targetSelector, value: targetValue }) => {
      const element = document.querySelector<HTMLInputElement>(targetSelector);
      return element?.value === targetValue;
    },
    { selector, value },
    { timeout: 5_000 }
  );
}

const EMAIL_BUTTON_SELECTORS = [
  "#idSIButton9",
  'input[type="submit"]',
  'button[type="submit"]',
  'button:has-text("Next")',
  'button:has-text("下一步")',
];

const PASSWORD_BUTTON_SELECTORS = [
  "#idSIButton9",
  'input[type="submit"]',
  'button:has-text("Sign in")',
  'button:has-text("登录")',
  'button:has-text("下一步")',
];

const STAY_SIGNED_IN_BUTTON_SELECTORS = [
  "#idSIButton9",
  'input[type="submit"]',
  'button:has-text("Yes")',
  'button:has-text("是")',
];

const CONSENT_BUTTON_SELECTORS = [
  'button:has-text("Accept")',
  'input[type="submit"][value="Accept"]',
  'input[type="button"][value="Accept"]',
  'input[value="Accept"]',
  'button:has-text("接受")',
  'input[type="submit"][value="接受"]',
  'input[type="button"][value="接受"]',
  'input[value="接受"]',
];

const SECURITY_INFO_SKIP_SELECTORS = [
  'a:has-text("Skip for now")',
  'button:has-text("Skip for now")',
  'input[value*="Skip for now"]',
  'text=Skip for now',
  'a:has-text("暂时跳过")',
  'button:has-text("暂时跳过")',
  'input[value*="暂时跳过"]',
  'text=暂时跳过',
];

async function clickFirstVisible(
  page: Page,
  selectors: string[],
  timeoutMs = 10_000
): Promise<string | null> {
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    for (const selector of selectors) {
      const locator = page.locator(selector).first();
      const visible = await locator.isVisible({ timeout: 250 }).catch(() => false);
      if (!visible) continue;
      const enabled = await locator.isEnabled({ timeout: 250 }).catch(() => false);
      if (!enabled) continue;

      await locator.click({ timeout: 5_000 });
      return selector;
    }

    await page.waitForTimeout(250);
  }

  return null;
}

async function clickPrimaryButton(page: Page, label: string): Promise<void> {
  const clicked = await clickFirstVisible(page, EMAIL_BUTTON_SELECTORS);
  if (!clicked) {
    throw new Error(`${label}: 未找到可点击的微软登录按钮`);
  }
}

async function clickExactButtonText(page: Page, labels: string[], timeoutMs = 2_000): Promise<string | null> {
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    for (const label of labels) {
      const button = page.getByRole("button", { name: label, exact: true }).first();
      if (await button.isVisible({ timeout: 250 }).catch(() => false)) {
        await button.click({ timeout: 5_000 });
        return `button:${label}`;
      }

      const text = page.getByText(label, { exact: true }).last();
      if (await text.isVisible({ timeout: 250 }).catch(() => false)) {
        await text.click({ timeout: 5_000 });
        return `text:${label}`;
      }
    }
    await page.waitForTimeout(250);
  }

  return null;
}

async function currentPageState(page: Page): Promise<MicrosoftPageClassification> {
  const bodyText = await page.locator("body").innerText({ timeout: 3_000 }).catch(() => "");
  return classifyMicrosoftPageState(bodyText, page.url());
}

function assertPageCanContinue(state: MicrosoftPageClassification): void {
  if (state.state === "error" || state.state === "manual_verification") {
    throw new Error(state.issue ?? "微软登录页需要人工处理");
  }
}

async function waitForLoginEntry(page: Page): Promise<"email" | "password" | "oauth_redirect"> {
  const waitPolicy = loginEntryWaitPolicy();
  for (let attempt = 0; attempt < waitPolicy.maxAttempts; attempt++) {
    const state = await currentPageState(page);
    assertPageCanContinue(state);
    if (state.state === "oauth_redirect") return "oauth_redirect";

    if (await page.locator(EMAIL_INPUT_SELECTOR).isVisible({ timeout: 250 }).catch(() => false)) {
      return "email";
    }
    if (await page.locator(PASSWORD_INPUT_SELECTOR).isVisible({ timeout: 250 }).catch(() => false)) {
      return "password";
    }

    if (state.state === "loading" && attempt >= waitPolicy.cancelLoadingAfterAttempts) {
      await clickExactButtonText(page, ["取消", "Cancel"], 1_000).catch(() => null);
    }
    await page.waitForTimeout(waitPolicy.pollMs);
  }

  throw new Error("page_changed: 授权页未进入邮箱、密码或 OAuth redirect 状态");
}

type PostLoginState = "password" | "security_info_prompt" | "passkey_setup" | "stay_signed_in" | "consent" | "oauth_redirect";

async function waitForPostEmailState(page: Page): Promise<PostLoginState> {
  for (let attempt = 0; attempt < 90; attempt++) {
    const state = await currentPageState(page);
    assertPageCanContinue(state);

    if (state.state === "oauth_redirect") return "oauth_redirect";
    if (await page.locator(PASSWORD_INPUT_SELECTOR).isVisible({ timeout: 250 }).catch(() => false)) {
      return "password";
    }
    if (
      state.state === "security_info_prompt" ||
      state.state === "passkey_setup" ||
      state.state === "stay_signed_in" ||
      state.state === "consent"
    ) {
      return state.state;
    }

    await page.waitForTimeout(1_000);
  }

  throw new Error("page_changed: 提交邮箱后未进入密码页或 OAuth 后续确认页");
}

async function waitForCodeOrTimeout(
  codePromise: Promise<string>,
  timeoutMs: number
): Promise<string | null> {
  return Promise.race([
    codePromise,
    new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
  ]).catch(() => null);
}

/**
 * 等待 redirect 到 localhost，从 URL 提取 authorization code。
 * 双保险：waitForURL（导航完成时）+ request 事件（请求发出时），任一捕获到 code 即完成。
 */
function watchRedirectCode(page: Page, timeoutMs = 90_000): { promise: Promise<string>; cancel: () => void } {
  let settled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const cleanup = () => {
    if (timer) clearTimeout(timer);
    page.off("request", onRequest);
  };

  const settle = (resolveOrReject: () => void) => {
    if (settled) return;
    settled = true;
    cleanup();
    resolveOrReject();
  };

  const onRequest = (request: Request) => {
    const url = request.url();
    if (!url.startsWith("http://localhost") && !url.startsWith("http://127.0.0.1")) return;
    const parsed = parseOAuthRedirect(url);
    if (parsed?.type === "code") {
      settle(() => resolveRef(parsed.code));
    } else if (parsed?.type === "error") {
      settle(() => rejectRef(new Error(`OAuth redirect 错误: ${parsed.message}`)));
    }
  };

  let resolveRef!: (code: string) => void;
  let rejectRef!: (error: Error) => void;

  const promise = new Promise<string>((resolve, reject) => {
    resolveRef = resolve;
    rejectRef = reject;
    timer = setTimeout(() => {
      settle(() => reject(new Error(`等待 OAuth redirect 超时 (${Math.round(timeoutMs / 1000)}s)`)));
    }, timeoutMs);

    page.waitForURL(
      (url) => url.hostname === "localhost" || url.hostname === "127.0.0.1",
      { timeout: timeoutMs }
    ).then(() => {
      const parsed = parseOAuthRedirect(page.url());
      if (parsed?.type === "code") {
        settle(() => resolve(parsed.code));
      } else {
        settle(() => reject(new Error(`OAuth redirect 错误: ${parsed?.message || "未返回 code"}`)));
      }
    }).catch(() => {
      // request 事件和外层 timer 继续兜底。
    });

    page.on("request", onRequest);
  });

  const cancel = () => {
    if (settled) return;
    settled = true;
    cleanup();
  };

  return { promise, cancel };
}

async function oauthLogin(
  context: BrowserContext,
  account: Account,
  options: { securityInfoRetryUsed?: boolean } = {}
): Promise<{ code: string; codeVerifier: string }> {
  const pkce = createPkcePair();
  const page = await context.newPage();
  let cancelRedirect: (() => void) | undefined;
  let skippedSecurityInfo = false;

  try {
    console.log("  [1] 打开授权页...");
    await page.goto(
      buildAuthUrl({
        authEndpoint: AUTH_ENDPOINT,
        clientId: CLIENT_ID!,
        redirectUri: REDIRECT_URI,
        scope: SCOPE,
        codeChallenge: pkce.codeChallenge,
      }),
      { waitUntil: "domcontentloaded", timeout: 30_000 }
    );

    console.log("  [2] 等待登录入口...");
    const entry = await waitForLoginEntry(page);
    if (entry === "oauth_redirect") {
      const parsed = parseOAuthRedirect(page.url());
      if (parsed?.type === "code") return { code: parsed.code, codeVerifier: pkce.codeVerifier };
      throw new Error(`OAuth redirect 错误: ${parsed?.message || "未返回 code"}`);
    }

    let postLoginState: Exclude<PostLoginState, "password" | "oauth_redirect"> | null = null;

    if (entry === "email") {
      console.log("  [2a] 填邮箱...");
      await domFill(page, EMAIL_INPUT_SELECTOR, account.email);
      await page.waitForTimeout(500);
      await clickPrimaryButton(page, "提交邮箱");

      console.log("  [3] 等密码框或 OAuth 后续确认页...");
      const nextState = await waitForPostEmailState(page);
      if (nextState === "oauth_redirect") {
        const parsed = parseOAuthRedirect(page.url());
        if (parsed?.type === "code") return { code: parsed.code, codeVerifier: pkce.codeVerifier };
        throw new Error(`OAuth redirect 错误: ${parsed?.message || "未返回 code"}`);
      }
      if (nextState === "password") {
        console.log("  [3] 已进入密码页...");
      } else {
        postLoginState = nextState;
        console.log(`  [3] 已进入 OAuth 后续确认页: ${nextState}`);
      }
    } else {
      console.log("  [3] 已进入密码页...");
    }

    const redirectWatcher = watchRedirectCode(page, 90_000);
    cancelRedirect = redirectWatcher.cancel;
    const codePromise = redirectWatcher.promise;

    if (!postLoginState) {
      assertPageCanContinue(await currentPageState(page));
      await domFill(page, PASSWORD_INPUT_SELECTOR, account.password);
      await page.waitForTimeout(500);
      const passwordClicked = await clickFirstVisible(page, PASSWORD_BUTTON_SELECTORS);
      if (!passwordClicked) throw new Error("提交密码: 未找到密码提交按钮");
      await dismissWindowsPasskeyPromptWithRetry();
    }

    // 步骤3: 密码提交后，可能出“保持登录”、OAuth 同意页，也可能直接 redirect。
    console.log("  [4] 等待 redirect 或后续确认页...");
    for (let attempt = 0; attempt < 90; attempt++) {
      if (attempt % 3 === 0 && await dismissWindowsPasskeyPrompt()) {
        console.log("  [4a] cancelled Windows passkey save prompt");
      }

      const code = await waitForCodeOrTimeout(codePromise, 2_000);
      if (code) return { code, codeVerifier: pkce.codeVerifier };

      const state = await currentPageState(page);
      console.log(`  [4] 当前页面状态: ${state.state}`);
      if (
        state.state === "error" &&
        skippedSecurityInfo &&
        !options.securityInfoRetryUsed &&
        state.issue?.includes("access_denied")
      ) {
        console.log("  [4b] 跳过安全信息后授权链路被中断，重新打开 OAuth 授权页...");
        cancelRedirect?.();
        await page.close().catch(() => {});
        return oauthLogin(context, account, { securityInfoRetryUsed: true });
      }
      assertPageCanContinue(state);

      if (state.state === "security_info_prompt") {
        const clicked = await clickFirstVisible(page, SECURITY_INFO_SKIP_SELECTORS, 2_000);
        if (clicked) {
          skippedSecurityInfo = true;
          console.log(`  [4a] 点击跳过安全信息提示: ${clicked}`);
        }
      } else if (state.state === "passkey_setup") {
        const clicked = await clickExactButtonText(page, ["下一步", "Next"], 2_000);
        if (clicked) console.log(`  [4a] 点击通行密钥设置下一步: ${clicked}`);
        if (clicked && await dismissWindowsPasskeyPromptWithRetry()) {
          console.log("  [4b] cancelled Windows passkey save prompt after passkey setup next");
        }
      } else if (state.state === "stay_signed_in") {
        const clicked = await clickFirstVisible(page, STAY_SIGNED_IN_BUTTON_SELECTORS, 2_000);
        if (clicked) console.log(`  [4a] 点击保持登录确认按钮: ${clicked}`);
      } else if (state.state === "consent") {
        const clicked = await clickExactButtonText(page, ["接受", "Accept"], 2_000)
          ?? await clickFirstVisible(page, CONSENT_BUTTON_SELECTORS, 2_000);
        if (clicked) console.log(`  [4a] 点击授权同意按钮: ${clicked}`);
      } else if (state.state === "password") {
        throw new Error("账号或密码错误，或登录尝试次数过多");
      } else if (state.state === "oauth_redirect") {
        const parsed = parseOAuthRedirect(page.url());
        if (parsed?.type === "code") return { code: parsed.code, codeVerifier: pkce.codeVerifier };
        throw new Error(`OAuth redirect 错误: ${parsed?.message || "未返回 code"}`);
      } else if (state.state === "unknown" || state.state === "email" || state.state === "loading") {
        if (attempt < 2 && await dismissWindowsPasskeyPromptWithRetry()) {
          console.log("  [4a] cancelled Windows passkey save prompt");
        }
        await page.waitForTimeout(1_000);
      }
    }

    throw new Error("page_changed: 登录后未进入已知的 OAuth 后续页面");
  } catch (e) {
    cancelRedirect?.();
    // 打印当前页面状态帮助诊断
    try {
      const currentUrl = page.url();
      const bodyText = await page.locator("body").innerText({ timeout: 3_000 }).catch(() => "N/A");
      console.log(`  [debug] 当前URL: ${currentUrl}`);
      console.log(`  [debug] 页面内容: ${bodyText.slice(0, 300)}`);
    } catch {}
    const screenshotPath = resolve(WORKSPACE_DIR, `debug-${timestampForPath()}-${account.email}.png`);
    await page.screenshot({ path: screenshotPath }).catch(() => {});
    console.log(`  截图已保存: ${screenshotPath}`);
    throw e;
  }
}

async function exchangeCode(code: string, codeVerifier: string): Promise<string> {
  const res = await fetch(TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: buildTokenRequestBody({
      clientId: CLIENT_ID!,
      code,
      redirectUri: REDIRECT_URI,
      scope: SCOPE,
      codeVerifier,
    }),
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`token exchange 失败 (${res.status}): ${text}`);
  }

  const json = (await res.json()) as { refresh_token?: string; error?: string };
  if (!json.refresh_token) {
    throw new Error(`token exchange 返回无 refresh_token: ${JSON.stringify(json)}`);
  }
  return json.refresh_token;
}

// ── 服务函数（供 Web API 调用）────────────────────────
export interface BatchProgress {
  total: number;
  processed: number;
  succeeded: number;
  failed: number;
  currentEmail: string | null;
  done: boolean;
}

export async function runBatch(
  accounts: Account[],
  onProgress?: (progress: BatchProgress) => void
): Promise<BatchProgress> {
  if (!CLIENT_ID) {
    throw new Error("缺少 MS_CLIENT_ID 环境变量。请在 .env 中设置 Azure 应用的 Client ID。");
  }
  if (accounts.length === 0) {
    throw new Error("没有有效账号。格式: email----password");
  }

  ensureWorkspaceDir();

  const state = readState(STATE_FILE);
  const done = readDoneEmails(OUTPUT_FILE);
  const todo = selectAccountsToProcess(accounts, done, {
    state,
    now: new Date(),
    retryFailed: false,
    maxAttempts: DEFAULT_MAX_ATTEMPTS,
    maxAttemptsPerDay: DEFAULT_MAX_ATTEMPTS_PER_DAY,
  });

  if (todo.length === 0) {
    const empty: BatchProgress = { total: 0, processed: 0, succeeded: 0, failed: 0, currentEmail: null, done: true };
    onProgress?.(empty);
    return empty;
  }

  const browser = await chromium.launch({
    channel: process.env.BROWSER_CHANNEL || "chrome",
    headless: false,
    args: browserLaunchArgs({ allowAutomationMasking: false }),
  });

  let succeeded = 0;
  let failed = 0;

  try {
    for (let i = 0; i < todo.length; i++) {
      const account = todo[i];
      const email = normalizeEmail(account.email);

      onProgress?.({
        total: todo.length,
        processed: i,
        succeeded,
        failed,
        currentEmail: email,
        done: false,
      });

      const context = await browser.newContext();
      await hardenBrowserContext(context);
      try {
        const { code, codeVerifier } = await oauthLogin(context, { ...account, email });
        const refreshToken = await exchangeCode(code, codeVerifier);
        appendLine(OUTPUT_FILE, formatTokenOutputLine(email, account.password, CLIENT_ID!, refreshToken));
        appendLine(IMPORT_OUTPUT_FILE, formatTokenImportLine(CLIENT_ID!, refreshToken));
        writeFileSync(resolve(TOKENS_DIR, `${email}__ms-oauth-refresh-token.txt`), formatTokenOutputLine(email, account.password, CLIENT_ID!, refreshToken) + "\n", "utf8");
        const attemptAt = new Date().toISOString();
        const previous = state.accounts[email];
        state.accounts[email] = {
          status: "succeeded",
          attempts: (previous?.attempts ?? 0) + 1,
          lastAttemptAt: attemptAt,
          attemptHistory: [...(previous?.attemptHistory ?? []), attemptAt],
        };
        writeState(STATE_FILE, state);
        succeeded++;
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        const classification = classifyTokenFailure(msg);
        const now = new Date();
        const attemptAt = now.toISOString();
        const previous = state.accounts[email];
        const next = classification.status === "cooldown"
          ? nextRetryAt(now, DEFAULT_COOLDOWN_MINUTES)
          : undefined;
        state.accounts[email] = {
          status: classification.status,
          failureType: classification.type as FailureType,
          reason: msg,
          attempts: (previous?.attempts ?? 0) + 1,
          lastAttemptAt: attemptAt,
          attemptHistory: [...(previous?.attemptHistory ?? []), attemptAt],
          ...(next ? { nextRetryAt: next } : {}),
        };
        writeState(STATE_FILE, state);
        appendLine(ERROR_FILE, `${email}----${classification.type}----${msg}`);
        failed++;
      } finally {
        await context.close();
        await sleep(ACCOUNT_DELAY_MS);
        await sleep(500);
      }
    }
  } finally {
    await browser.close();
  }

  const result: BatchProgress = {
    total: todo.length,
    processed: todo.length,
    succeeded,
    failed,
    currentEmail: null,
    done: true,
  };
  onProgress?.(result);
  return result;
}

/** 读取当前状态文件，供 Web 页面展示账号状态用 */
export function readTokenState(): TokenStateFile {
  ensureWorkspaceDir();
  return readState(STATE_FILE);
}

// ── CLI 入口 ─────────────────────────────────────────
async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (!CLIENT_ID) {
    console.error("缺少 MS_CLIENT_ID 环境变量。请在 .env 中设置 Azure 应用的 Client ID。");
    process.exit(1);
  }

  const accounts = readAccounts(options.inputFile);
  if (accounts.length === 0) {
    console.error("输入文件中没有有效账号。格式: email----password");
    process.exit(1);
  }

  if (options.dryRun) {
    const state = readState(STATE_FILE);
    const done = readDoneEmails(OUTPUT_FILE);
    const todo = selectAccountsToProcess(accounts, done, {
      state,
      now: new Date(),
      retryFailed: options.retryFailed,
      maxAccounts: options.maxAccounts,
      maxAttempts: options.maxAttempts,
      maxAttemptsPerDay: options.maxAttemptsPerDay,
    });
    console.log(`共 ${accounts.length} 个账号，已完成 ${done.size} 个，本次待处理 ${todo.length} 个`);
    console.log("dry-run 模式，不会启动浏览器或写入结果。");
    for (const account of todo) console.log(`  WOULD_PROCESS ${account.email}`);
    return;
  }

  const result = await runBatch(accounts, (p) => {
    if (!p.done) {
      console.log(`进度: ${p.processed}/${p.total} 成功 ${p.succeeded} 失败 ${p.failed} 当前: ${p.currentEmail}`);
    }
  });

  console.log(`\n完成: 成功 ${result.succeeded}，失败 ${result.failed}`);
  if (result.failed > 0) console.log(`失败详情见 ${ERROR_FILE}`);
  console.log(`兼容结果见 ${OUTPUT_FILE}`);
  console.log(`导入格式见 ${IMPORT_OUTPUT_FILE}`);
}

main().catch((e) => {
  console.error("致命错误:", e);
  process.exit(1);
});
