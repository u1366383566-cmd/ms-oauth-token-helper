import { createHash, randomBytes } from "node:crypto";

export interface Account {
  email: string;
  password: string;
}

export type FailureType =
  | "credential_invalid"
  | "rate_limited"
  | "manual_verification_required"
  | "oauth_config_error"
  | "network_error"
  | "page_changed"
  | "token_exchange_error";

export type AccountRunStatus = "succeeded" | "failed_permanent" | "cooldown";

export interface AccountRunState {
  status: AccountRunStatus;
  failureType?: FailureType;
  reason?: string;
  attempts: number;
  lastAttemptAt?: string;
  nextRetryAt?: string;
  attemptHistory?: string[];
}

export interface TokenStateFile {
  accounts: Record<string, AccountRunState>;
}

export interface FailureClassification {
  type: FailureType;
  status: Exclude<AccountRunStatus, "succeeded">;
  retryable: boolean;
}

export type MicrosoftPageState =
  | "loading"
  | "email"
  | "password"
  | "stay_signed_in"
  | "security_info_prompt"
  | "passkey_setup"
  | "consent"
  | "manual_verification"
  | "error"
  | "oauth_redirect"
  | "unknown";

export interface MicrosoftPageClassification {
  state: MicrosoftPageState;
  issue?: string;
}

export type OAuthRedirectResult =
  | { type: "code"; code: string }
  | { type: "error"; message: string };

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
}

export function windowsPasskeyPromptTitles(): string[] {
  return [
    "Windows \u5b89\u5168\u4e2d\u5fc3",
    "Windows Security",
    "\u4fdd\u5b58\u901a\u884c\u5bc6\u94a5",
    "\u901a\u884c\u5bc6\u94a5",
    "login.microsoft.com \u7684\u901a\u884c\u5bc6\u94a5",
    "Save passkey",
    "Passkey",
  ];
}

export function windowsPasskeyCancelButtonNames(): string[] {
  return ["\u53d6\u6d88", "Cancel", "\u4e0d\u4fdd\u5b58", "Don\u2019t save", "Don't save"];
}

export function passkeyPromptDismissPolicy(): { maxMs: number; pollMs: number } {
  return {
    maxMs: 45_000,
    pollMs: 250,
  };
}

export function createPkceChallenge(codeVerifier: string): string {
  return createHash("sha256").update(codeVerifier).digest("base64url");
}

export function createPkcePair(): PkcePair {
  const codeVerifier = randomBytes(64).toString("base64url");
  return {
    codeVerifier,
    codeChallenge: createPkceChallenge(codeVerifier),
  };
}

export function buildAuthUrl(options: {
  authEndpoint: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  codeChallenge: string;
}): string {
  const params = new URLSearchParams({
    client_id: options.clientId,
    response_type: "code",
    redirect_uri: options.redirectUri,
    scope: options.scope,
    response_mode: "query",
    code_challenge: options.codeChallenge,
    code_challenge_method: "S256",
  });
  return `${options.authEndpoint}?${params}`;
}

export function buildTokenRequestBody(options: {
  clientId: string;
  code: string;
  redirectUri: string;
  scope: string;
  codeVerifier: string;
}): URLSearchParams {
  return new URLSearchParams({
    grant_type: "authorization_code",
    client_id: options.clientId,
    code: options.code,
    redirect_uri: options.redirectUri,
    scope: options.scope,
    code_verifier: options.codeVerifier,
  });
}

export function formatTokenOutputLine(
  email: string,
  password: string,
  clientId: string,
  refreshToken: string
): string {
  return `${email}----${password}----${clientId}----${refreshToken}`;
}

export function formatTokenImportLine(clientId: string, refreshToken: string): string {
  return `${clientId}----${refreshToken}`;
}

export function microsoftVisibleInputSelector(name: string): string {
  return `input[name="${name}"]:not([aria-hidden="true"]):not(.moveOffScreen)`;
}

export function loginEntryWaitPolicy(): {
  maxAttempts: number;
  pollMs: number;
  cancelLoadingAfterAttempts: number;
} {
  return {
    maxAttempts: 90,
    pollMs: 1_000,
    cancelLoadingAfterAttempts: 8,
  };
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function parseAccountLines(lines: string[]): Account[] {
  const seen = new Set<string>();

  return lines
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const parts = line.includes("----") ? line.split("----") : line.split(/\t/);
      if (parts.length < 2) return null;
      const email = normalizeEmail(parts[0]);
      const password = parts.slice(1).join(line.includes("----") ? "----" : "\t").trim();
      if (!email || !password || !email.includes("@") || seen.has(email)) {
        return null;
      }
      seen.add(email);
      return { email, password };
    })
    .filter((a): a is Account => a !== null);
}

export function readTokenStateText(rawText: string): {
  state: TokenStateFile;
  malformed: boolean;
} {
  try {
    const raw = JSON.parse(rawText) as Partial<TokenStateFile>;
    const accounts: Record<string, AccountRunState> = {};
    for (const [email, entry] of Object.entries(raw.accounts ?? {})) {
      accounts[normalizeEmail(email)] = entry;
    }
    return { state: { accounts }, malformed: false };
  } catch {
    return { state: { accounts: {} }, malformed: true };
  }
}

export function parseOAuthRedirect(rawUrl: string): OAuthRedirectResult | null {
  const url = new URL(rawUrl);
  if (url.hostname !== "localhost" && url.hostname !== "127.0.0.1") return null;

  const code = url.searchParams.get("code");
  if (code) return { type: "code", code };

  const error = url.searchParams.get("error");
  if (!error) return { type: "error", message: "OAuth redirect 未返回 code" };

  const description = url.searchParams.get("error_description");
  return {
    type: "error",
    message: description ? `${error}: ${description}` : error,
  };
}

export function classifyMicrosoftLoginPage(bodyText: string): string | null {
  const normalized = bodyText.toLowerCase();

  if (
    normalized.includes("help us protect your account") ||
    normalized.includes("approve sign in request") ||
    normalized.includes("enter code") ||
    normalized.includes("verification") ||
    normalized.includes("two-step") ||
    normalized.includes("captcha") ||
    bodyText.includes("验证码") ||
    bodyText.includes("输入代码") ||
    bodyText.includes("安全代码") ||
    bodyText.includes("验证你的身份") ||
    bodyText.includes("帮助我们保护你的帐户") ||
    bodyText.includes("双重验证")
  ) {
    return "需要人工验证或双重验证，脚本不会绕过该步骤";
  }

  if (
    normalized.includes("account or password is incorrect") ||
    normalized.includes("password is incorrect") ||
    bodyText.includes("密码不正确") ||
    bodyText.includes("账号或密码")
  ) {
    return "账号或密码错误";
  }

  if (
    normalized.includes("too many times") ||
    bodyText.includes("不正确的帐户或密码") ||
    bodyText.includes("尝试登录的次数过多")
  ) {
    return "账号或密码错误，或登录尝试次数过多";
  }

  return null;
}

export function classifyTokenFailure(message: string): FailureClassification {
  const normalized = message.toLowerCase();

  if (
    message.includes("尝试登录的次数过多") ||
    normalized.includes("too many times") ||
    normalized.includes("rate limit") ||
    normalized.includes("rate-limited")
  ) {
    return {
      type: "rate_limited",
      status: "cooldown",
      retryable: true,
    };
  }

  if (
    message.includes("账号或密码") ||
    message.includes("不正确的帐户或密码") ||
    normalized.includes("account or password is incorrect") ||
    normalized.includes("password is incorrect")
  ) {
    return {
      type: "credential_invalid",
      status: "failed_permanent",
      retryable: false,
    };
  }

  if (
    message.includes("人工验证") ||
    message.includes("双重验证") ||
    message.includes("验证码") ||
    normalized.includes("captcha") ||
    normalized.includes("two-step")
  ) {
    return {
      type: "manual_verification_required",
      status: "failed_permanent",
      retryable: false,
    };
  }

  if (
    normalized.includes("net::") ||
    normalized.includes("network") ||
    normalized.includes("timeout")
  ) {
    return {
      type: "network_error",
      status: "cooldown",
      retryable: true,
    };
  }

  if (
    normalized.includes("invalid_client") ||
    normalized.includes("unauthorized_client") ||
    normalized.includes("redirect_uri") ||
    normalized.includes("ms_client_id") ||
    message.includes("缺少 MS_CLIENT_ID")
  ) {
    return {
      type: "oauth_config_error",
      status: "failed_permanent",
      retryable: false,
    };
  }

  if (
    normalized.includes("token exchange") ||
    normalized.includes("invalid_grant") ||
    normalized.includes("access_denied")
  ) {
    return {
      type: "token_exchange_error",
      status: "cooldown",
      retryable: true,
    };
  }

  if (
    normalized.includes("page_changed") ||
    normalized.includes("element was detached") ||
    normalized.includes("execution context was destroyed") ||
    normalized.includes("subtree intercepts pointer events") ||
    message.includes("页面结构")
  ) {
    return {
      type: "page_changed",
      status: "cooldown",
      retryable: true,
    };
  }

  if (
    normalized.includes("net::") ||
    normalized.includes("network") ||
    normalized.includes("timeout") ||
    message.includes("超时")
  ) {
    return {
      type: "network_error",
      status: "cooldown",
      retryable: true,
    };
  }

  return {
    type: "page_changed",
    status: "cooldown",
    retryable: true,
  };
}

export function classifyMicrosoftPageState(
  bodyText: string,
  rawUrl: string
): MicrosoftPageClassification {
  const redirect = parseOAuthRedirect(rawUrl);
  if (redirect?.type === "code") return { state: "oauth_redirect" };
  if (redirect?.type === "error") return { state: "error", issue: `OAuth redirect 错误: ${redirect.message}` };

  const normalized = bodyText.toLowerCase();
  if (
    (
      normalized.includes("let's protect your account") ||
      normalized.includes("help us protect your account") ||
      bodyText.includes("让我们来保护你的帐户") ||
      bodyText.includes("帮助我们保护你的帐户")
    ) &&
    (
      normalized.includes("skip for now") ||
      bodyText.includes("暂时跳过")
    )
  ) {
    return { state: "security_info_prompt" };
  }

  const issue = classifyMicrosoftLoginPage(bodyText);
  if (issue) {
    if (issue.includes("验证")) return { state: "manual_verification", issue };
    return { state: "error", issue };
  }

  if (
    normalized.includes("trying to sign you in") ||
    bodyText.includes("尝试使你登录")
  ) {
    return { state: "loading" };
  }

  if (
    rawUrl.includes("/fido/create") ||
    normalized.includes("setting up your passkey") ||
    bodyText.includes("正在设置密钥")
  ) {
    return { state: "passkey_setup" };
  }

  if (
    normalized.includes("permissions requested") ||
    normalized.includes("accept") ||
    bodyText.includes("是否允许此应用访问你的信息") ||
    bodyText.includes("需要得到你的许可") ||
    bodyText.includes("读取你的邮件") ||
    bodyText.includes("接受")
  ) {
    return { state: "consent" };
  }

  if (
    normalized.includes("enter password") ||
    bodyText.includes("输入你的密码") ||
    bodyText.includes("输入密码")
  ) {
    return { state: "password" };
  }

  if (
    normalized.includes("stay signed in") ||
    bodyText.includes("保持登录") ||
    bodyText.includes("保持登录状态")
  ) {
    return { state: "stay_signed_in" };
  }

  if (
    normalized.includes("sign in") ||
    normalized.includes("email") ||
    bodyText.includes("电子邮件") ||
    bodyText.includes("登录")
  ) {
    return { state: "email" };
  }

  return { state: "unknown" };
}

export function nextRetryAt(now: Date, cooldownMinutes: number): string {
  return new Date(now.getTime() + cooldownMinutes * 60_000).toISOString();
}

export function selectAccountsToProcess(
  accounts: Account[],
  doneEmails: Set<string>,
  options: {
    state: TokenStateFile;
    now: Date;
    retryFailed: boolean;
    maxAccounts?: number;
    maxAttempts?: number;
    maxAttemptsPerDay?: number;
  }
): Account[] {
  const selected: Account[] = [];
  const max = options.maxAccounts ?? 1;
  const normalizedDone = new Set(Array.from(doneEmails, normalizeEmail));
  const maxAttempts = options.maxAttempts ?? 2;
  const maxAttemptsPerDay = options.maxAttemptsPerDay ?? 1;
  const today = options.now.toISOString().slice(0, 10);

  for (const account of accounts) {
    const email = normalizeEmail(account.email);
    if (selected.length >= max) break;
    if (normalizedDone.has(email)) continue;

    const entry = options.state.accounts[email];
    if ((entry?.attempts ?? 0) >= maxAttempts) continue;
    if (!options.retryFailed && entry?.status === "failed_permanent") continue;
    if (!options.retryFailed && entry?.status === "cooldown") {
      const next = entry.nextRetryAt ? Date.parse(entry.nextRetryAt) : Number.POSITIVE_INFINITY;
      if (Number.isNaN(next) || next > options.now.getTime()) continue;
      selected.push(account);
      continue;
    }

    const attemptsToday = (entry?.attemptHistory ?? [])
      .filter((attemptAt) => attemptAt.slice(0, 10) === today)
      .length;
    const lastAttemptIsToday = entry?.lastAttemptAt?.slice(0, 10) === today ? 1 : 0;
    if (Math.max(attemptsToday, lastAttemptIsToday) >= maxAttemptsPerDay) continue;

    selected.push(account);
  }

  return selected;
}
