import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyMicrosoftLoginPage,
  classifyMicrosoftPageState,
  classifyTokenFailure,
  buildAuthUrl,
  buildTokenRequestBody,
  createPkceChallenge,
  createPkcePair,
  formatTokenImportLine,
  formatTokenOutputLine,
  loginEntryWaitPolicy,
  microsoftVisibleInputSelector,
  nextRetryAt,
  normalizeEmail,
  passkeyPromptDismissPolicy,
  windowsPasskeyCancelButtonNames,
  windowsPasskeyPromptTitles,
  parseOAuthRedirect,
  parseAccountLines,
  readTokenStateText,
  selectAccountsToProcess,
} from "./ms-oauth-tokens-helpers.js";

test("parseOAuthRedirect extracts authorization code from localhost redirect", () => {
  assert.deepEqual(parseOAuthRedirect("http://localhost/?code=abc123&state=x"), {
    type: "code",
    code: "abc123",
  });
});

test("parseOAuthRedirect reports OAuth errors from localhost redirect", () => {
  assert.deepEqual(
    parseOAuthRedirect("http://localhost/?error=access_denied&error_description=User%20cancelled"),
    {
      type: "error",
      message: "access_denied: User cancelled",
    }
  );
});

test("parseOAuthRedirect ignores non-local URLs", () => {
  assert.equal(parseOAuthRedirect("https://login.microsoftonline.com/common/oauth2/v2.0/authorize"), null);
});

test("classifyMicrosoftLoginPage detects manual verification and credential errors", () => {
  assert.equal(
    classifyMicrosoftLoginPage("Help us protect your account Enter the code shown"),
    "需要人工验证或双重验证，脚本不会绕过该步骤"
  );
  assert.equal(
    classifyMicrosoftLoginPage("Your account or password is incorrect"),
    "账号或密码错误"
  );
  assert.equal(
    classifyMicrosoftLoginPage("你使用不正确的帐户或密码尝试登录的次数过多。"),
    "账号或密码错误，或登录尝试次数过多"
  );
});

test("parseAccountLines accepts dash and tab separated account rows", () => {
  assert.deepEqual(
    parseAccountLines([
      "# comment",
      "User1@Outlook.com----pass1",
      "user2@hotmail.com\tpass2",
      "user1@outlook.com----duplicate",
      "missing-password----",
      "not-an-email----pass",
      "",
    ]),
    [
      { email: "user1@outlook.com", password: "pass1" },
      { email: "user2@hotmail.com", password: "pass2" },
    ]
  );
});

test("normalizeEmail lowercases and trims addresses used for matching", () => {
  assert.equal(normalizeEmail(" User.Name@Outlook.COM "), "user.name@outlook.com");
});

test("classifyTokenFailure separates permanent and retryable failures", () => {
  assert.deepEqual(classifyTokenFailure("账号或密码错误"), {
    type: "credential_invalid",
    status: "failed_permanent",
    retryable: false,
  });
  assert.deepEqual(classifyTokenFailure("你使用不正确的帐户或密码尝试登录的次数过多。"), {
    type: "rate_limited",
    status: "cooldown",
    retryable: true,
  });
  assert.deepEqual(classifyTokenFailure("等待 OAuth redirect 超时 (90s)"), {
    type: "network_error",
    status: "cooldown",
    retryable: true,
  });
  assert.deepEqual(classifyTokenFailure("page_changed: 登录后未进入已知的 OAuth 后续页面"), {
    type: "page_changed",
    status: "cooldown",
    retryable: true,
  });
  assert.deepEqual(classifyTokenFailure("page.goto: net::ERR_NETWORK_CHANGED"), {
    type: "network_error",
    status: "cooldown",
    retryable: true,
  });
  assert.deepEqual(classifyTokenFailure("token exchange 失败 (400): invalid_grant"), {
    type: "token_exchange_error",
    status: "cooldown",
    retryable: true,
  });
  assert.deepEqual(
    classifyTokenFailure(
      'page.waitForSelector: Timeout 20000ms exceeded waiting for input[name="passwd"] at https://login.live.com/oauth20_authorize.srf?redirect_uri=http%3A%2F%2Flocalhost'
    ),
    {
      type: "network_error",
      status: "cooldown",
      retryable: true,
    }
  );
});

test("selectAccountsToProcess skips completed, permanent failed, and cooling down accounts", () => {
  const accounts = [
    { email: "done@outlook.com", password: "p1" },
    { email: "bad@outlook.com", password: "p2" },
    { email: "wait@outlook.com", password: "p3" },
    { email: "soon@outlook.com", password: "p4" },
  ];

  const selected = selectAccountsToProcess(accounts, new Set(["done@outlook.com"]), {
    now: new Date("2026-07-02T10:00:00.000Z"),
    maxAccounts: 10,
    retryFailed: false,
    state: {
      accounts: {
        "bad@outlook.com": {
          status: "failed_permanent",
          failureType: "credential_invalid",
          reason: "账号或密码错误",
          attempts: 2,
          lastAttemptAt: "2026-07-02T09:00:00.000Z",
        },
        "wait@outlook.com": {
          status: "cooldown",
          failureType: "network_error",
          reason: "network changed",
          attempts: 1,
          lastAttemptAt: "2026-07-02T09:00:00.000Z",
          nextRetryAt: "2026-07-02T11:00:00.000Z",
        },
      },
    },
  });

  assert.deepEqual(selected.map((a) => a.email), ["soon@outlook.com"]);
});

test("selectAccountsToProcess retries failed accounts only when explicitly requested", () => {
  const accounts = [{ email: "bad@outlook.com", password: "p2" }];
  const state = {
    accounts: {
      "bad@outlook.com": {
        status: "failed_permanent" as const,
        failureType: "credential_invalid" as const,
        reason: "账号或密码错误",
        attempts: 2,
        lastAttemptAt: "2026-07-02T09:00:00.000Z",
      },
    },
  };

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T10:00:00.000Z"),
      maxAccounts: 10,
      retryFailed: false,
      state,
    }),
    []
  );
  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T10:00:00.000Z"),
      maxAccounts: 10,
      retryFailed: true,
      maxAttempts: 2,
      maxAttemptsPerDay: 1,
      state,
    }),
    []
  );
});

test("selectAccountsToProcess allows expired cooldown accounts even after an attempt today", () => {
  const accounts = [{ email: "wait@outlook.com", password: "p3" }];

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T12:00:00.000Z"),
      maxAccounts: 10,
      retryFailed: false,
      state: {
        accounts: {
          "wait@outlook.com": {
            status: "cooldown",
            failureType: "network_error",
            reason: "等待 OAuth redirect 超时 (90s)",
            attempts: 1,
            lastAttemptAt: "2026-07-02T09:00:00.000Z",
            attemptHistory: ["2026-07-02T09:00:00.000Z"],
            nextRetryAt: "2026-07-02T11:00:00.000Z",
          },
        },
      },
    }),
    accounts
  );
});

test("selectAccountsToProcess skips cooldown accounts with invalid retry time", () => {
  const accounts = [{ email: "wait@outlook.com", password: "p3" }];

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T12:00:00.000Z"),
      maxAccounts: 10,
      retryFailed: false,
      state: {
        accounts: {
          "wait@outlook.com": {
            status: "cooldown",
            failureType: "network_error",
            reason: "network changed",
            attempts: 1,
            nextRetryAt: "not-a-date",
          },
        },
      },
    }),
    []
  );
});

test("selectAccountsToProcess still caps explicit retries by total attempts", () => {
  const accounts = [{ email: "bad@outlook.com", password: "p2" }];

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T12:00:00.000Z"),
      retryFailed: true,
      maxAccounts: 10,
      maxAttempts: 2,
      maxAttemptsPerDay: 10,
      state: {
        accounts: {
          "bad@outlook.com": {
            status: "failed_permanent",
            failureType: "credential_invalid",
            reason: "账号或密码错误",
            attempts: 2,
          },
        },
      },
    }),
    []
  );
});

test("readTokenStateText normalizes valid state email keys and preserves fields", () => {
  assert.deepEqual(
    readTokenStateText(JSON.stringify({
      accounts: {
        "USER@OUTLOOK.COM": {
          status: "cooldown",
          failureType: "network_error",
          reason: "network changed",
          attempts: 1,
          nextRetryAt: "2026-07-02T11:00:00.000Z",
        },
      },
    })),
    {
      malformed: false,
      state: {
        accounts: {
          "user@outlook.com": {
            status: "cooldown",
            failureType: "network_error",
            reason: "network changed",
            attempts: 1,
            nextRetryAt: "2026-07-02T11:00:00.000Z",
          },
        },
      },
    }
  );
});

test("nextRetryAt adds cooldown minutes to current time", () => {
  assert.equal(
    nextRetryAt(new Date("2026-07-02T10:00:00.000Z"), 60),
    "2026-07-02T11:00:00.000Z"
  );
});

test("selectAccountsToProcess normalizes done and state email keys", () => {
  const accounts = [
    { email: "user@outlook.com", password: "p1" },
    { email: "next@outlook.com", password: "p2" },
  ];

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(["USER@OUTLOOK.COM"]), {
      now: new Date("2026-07-02T10:00:00.000Z"),
      maxAccounts: 1,
      retryFailed: false,
      state: { accounts: {} },
    }).map((a) => a.email),
    ["next@outlook.com"]
  );
});

test("selectAccountsToProcess defaults to one account per run", () => {
  const accounts = [
    { email: "one@outlook.com", password: "p1" },
    { email: "two@outlook.com", password: "p2" },
  ];

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T10:00:00.000Z"),
      retryFailed: false,
      state: { accounts: {} },
    }).map((a) => a.email),
    ["one@outlook.com"]
  );
});

test("selectAccountsToProcess allows explicit retry within max attempt limits", () => {
  const accounts = [{ email: "bad@outlook.com", password: "p2" }];
  const state = {
    accounts: {
      "bad@outlook.com": {
        status: "failed_permanent" as const,
        failureType: "credential_invalid" as const,
        reason: "账号或密码错误",
        attempts: 1,
        lastAttemptAt: "2026-07-01T09:00:00.000Z",
      },
    },
  };

  assert.deepEqual(
    selectAccountsToProcess(accounts, new Set(), {
      now: new Date("2026-07-02T10:00:00.000Z"),
      retryFailed: true,
      maxAttempts: 2,
      maxAttemptsPerDay: 1,
      state,
    }),
    accounts
  );
});

test("classifyMicrosoftPageState identifies password, consent, stay signed in, and error pages", () => {
  assert.equal(classifyMicrosoftPageState("输入你的密码", "https://login.live.com/").state, "password");
  assert.equal(classifyMicrosoftPageState("保持登录状态?", "https://login.live.com/").state, "stay_signed_in");
  assert.equal(classifyMicrosoftPageState("Permissions requested Accept", "https://login.microsoftonline.com/").state, "consent");
  assert.equal(
    classifyMicrosoftPageState("是否允许此应用访问你的信息? 未验证 读取你的邮件 接受", "https://account.live.com/Consent/Update").state,
    "consent"
  );
  assert.deepEqual(
    classifyMicrosoftPageState("你使用不正确的帐户或密码尝试登录的次数过多。", "https://login.live.com/"),
    {
      state: "error",
      issue: "账号或密码错误，或登录尝试次数过多",
    }
  );
});

test("classifyMicrosoftPageState treats skippable security info prompt as non-manual", () => {
  assert.equal(
    classifyMicrosoftPageState(
      "Let's protect your account Use a personal email Skip for now (6 days until this is required) Next",
      "https://account.live.com/proofs/Add"
    ).state,
    "security_info_prompt"
  );
  assert.equal(
    classifyMicrosoftPageState(
      "让我们来保护你的帐户 添加另一种方法来验证你的身份 备用电子邮件地址 电话号码 暂时跳过(7 天后必须输入)",
      "https://account.live.com/proofs/Add"
    ).state,
    "security_info_prompt"
  );
});

test("classifyMicrosoftPageState identifies Microsoft sign-in loading interstitial", () => {
  assert.equal(
    classifyMicrosoftPageState("尝试使你登录\n取消", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize").state,
    "loading"
  );
  assert.equal(
    classifyMicrosoftPageState("Trying to sign you in\nCancel", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize").state,
    "loading"
  );
});

test("classifyMicrosoftPageState identifies passkey setup page", () => {
  assert.equal(
    classifyMicrosoftPageState(
      "正在设置密钥...\n你的设备正在打开安全窗口。按照说明完成密钥设置。\n取消 下一步",
      "https://login.microsoft.com/consumers/fido/create?mkt=zh-CN"
    ).state,
    "passkey_setup"
  );
  assert.equal(
    classifyMicrosoftPageState(
      "Setting up your passkey...\nYour device is opening a security window.\nCancel Next",
      "https://login.microsoft.com/consumers/fido/create"
    ).state,
    "passkey_setup"
  );
});

test("classifyMicrosoftPageState treats error text as error before consent-like text", () => {
  assert.deepEqual(
    classifyMicrosoftPageState(
      "Permissions requested Accept 你使用不正确的帐户或密码尝试登录的次数过多。",
      "https://login.microsoftonline.com/"
    ),
    {
      state: "error",
      issue: "账号或密码错误，或登录尝试次数过多",
    }
  );
});

test("readTokenStateText recovers from malformed JSON", () => {
  assert.deepEqual(readTokenStateText("{not-json"), {
    state: { accounts: {} },
    malformed: true,
  });
});

test("createPkcePair generates OAuth-safe verifier and S256 challenge", () => {
  const { codeVerifier, codeChallenge } = createPkcePair();
  const safe = /^[A-Za-z0-9_-]+$/;

  assert.ok(codeVerifier.length >= 43);
  assert.ok(codeVerifier.length <= 128);
  assert.match(codeVerifier, safe);
  assert.match(codeChallenge, safe);
  assert.equal(codeChallenge, createPkceChallenge(codeVerifier));
});

test("createPkceChallenge matches the RFC 7636 S256 example", () => {
  assert.equal(
    createPkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  );
});

test("buildAuthUrl includes PKCE challenge and no client secret", () => {
  const url = new URL(
    buildAuthUrl({
      authEndpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
      clientId: "client-id",
      redirectUri: "http://localhost",
      scope: "https://graph.microsoft.com/Mail.Read offline_access",
      codeChallenge: "challenge",
    })
  );

  assert.equal(url.searchParams.get("client_id"), "client-id");
  assert.equal(url.searchParams.get("code_challenge"), "challenge");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.get("client_secret"), null);
});

test("buildTokenRequestBody includes PKCE verifier and no client secret", () => {
  const body = buildTokenRequestBody({
    clientId: "client-id",
    code: "auth-code",
    redirectUri: "http://localhost",
    scope: "https://graph.microsoft.com/Mail.Read offline_access",
    codeVerifier: "verifier",
  });

  assert.equal(body.get("grant_type"), "authorization_code");
  assert.equal(body.get("client_id"), "client-id");
  assert.equal(body.get("code"), "auth-code");
  assert.equal(body.get("redirect_uri"), "http://localhost");
  assert.equal(body.get("scope"), "https://graph.microsoft.com/Mail.Read offline_access");
  assert.equal(body.get("code_verifier"), "verifier");
  assert.equal(body.get("client_secret"), null);
});

test("token output format keeps legacy output and import-only line", () => {
  assert.equal(
    formatTokenOutputLine("user@outlook.com", "password", "client-id", "refresh-token"),
    "user@outlook.com----password----client-id----refresh-token"
  );
  assert.equal(formatTokenImportLine("client-id", "refresh-token"), "client-id----refresh-token");
});

test("microsoftVisibleInputSelector excludes hidden Microsoft prefill inputs", () => {
  assert.equal(
    microsoftVisibleInputSelector("passwd"),
    'input[name="passwd"]:not([aria-hidden="true"]):not(.moveOffScreen)'
  );
});

test("loginEntryWaitPolicy waits long enough for slow Microsoft interstitials", () => {
  assert.deepEqual(loginEntryWaitPolicy(), {
    maxAttempts: 90,
    pollMs: 1_000,
    cancelLoadingAfterAttempts: 8,
  });
});

test("windowsPasskeyPromptTitles covers Chinese and English Windows Security prompts", () => {
  assert.deepEqual(windowsPasskeyPromptTitles(), [
    "Windows \u5b89\u5168\u4e2d\u5fc3",
    "Windows Security",
    "\u4fdd\u5b58\u901a\u884c\u5bc6\u94a5",
    "\u901a\u884c\u5bc6\u94a5",
    "login.microsoft.com \u7684\u901a\u884c\u5bc6\u94a5",
    "Save passkey",
    "Passkey",
  ]);
});

test("windowsPasskeyCancelButtonNames covers Chinese and English cancel buttons", () => {
  assert.deepEqual(windowsPasskeyCancelButtonNames(), ["\u53d6\u6d88", "Cancel", "\u4e0d\u4fdd\u5b58", "Don\u2019t save", "Don't save"]);
});

test("passkeyPromptDismissPolicy waits long enough for delayed Windows prompt", () => {
  assert.deepEqual(passkeyPromptDismissPolicy(), {
    maxMs: 45_000,
    pollMs: 250,
  });
});
