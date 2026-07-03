import "./env.js";
import express from "express";
import { resolve, dirname } from "node:path";
import { existsSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { runBatch, readTokenState, type BatchProgress } from "./ms-oauth-tokens.js";
import { parseAccountLines, normalizeEmail } from "./ms-oauth-tokens-helpers.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = resolve(__dirname, "data");
const TOKENS_DIR = resolve(DATA_DIR, "tokens");
const WEB_DIR = resolve(__dirname, "web");

const ROOT_DOWNLOADS = ["errors.txt"];

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.static(WEB_DIR));

let currentProgress: BatchProgress | null = null;
let running = false;

// ── 解析账号文本，合并历史状态 ──────────────────────
app.post("/api/accounts/parse", (req, res) => {
  try {
    const text = String(req.body?.text ?? "");
    const accounts = parseAccountLines(text.split(/\r?\n/));
    const state = readTokenState();

    // 预读 tokens 目录，用于匹配已成功账号的单账号文件
    const tokenFiles = existsSync(TOKENS_DIR)
      ? readdirSync(TOKENS_DIR).filter((name) => name.endsWith(".txt"))
      : [];

    const result = accounts.map((a) => {
      const email = normalizeEmail(a.email);
      const entry = state.accounts[email];
      const status = entry?.status ?? "pending";
      const expectedName = `${email}__ms-oauth-refresh-token.txt`;
      const tokenFile = status === "succeeded" && tokenFiles.includes(expectedName) ? expectedName : null;
      return {
        email,
        password: a.password,
        status,
        failureType: entry?.failureType ?? null,
        reason: entry?.reason ?? null,
        attempts: entry?.attempts ?? 0,
        lastAttemptAt: entry?.lastAttemptAt ?? null,
        nextRetryAt: entry?.nextRetryAt ?? null,
        tokenFile,
      };
    });

    // 不把密码返回给前端
    res.json({
      accounts: result.map((a) => ({ ...a, password: "***" })),
    });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : "解析失败" });
  }
});

// ── 启动批次处理 ────────────────────────────────────
// 前端传原始文本，后端重新解析拿到完整账号（含密码）
app.post("/api/run", async (req, res) => {
  if (running) {
    res.status(409).json({ error: "已有任务在运行中" });
    return;
  }

  const text = String(req.body?.text ?? "");
  if (!text.trim()) {
    res.status(400).json({ error: "没有账号需要处理" });
    return;
  }

  const accounts = parseAccountLines(text.split(/\r?\n/));
  if (accounts.length === 0) {
    res.status(400).json({ error: "没有有效账号" });
    return;
  }

  running = true;
  currentProgress = { total: 0, processed: 0, succeeded: 0, failed: 0, currentEmail: null, done: false };

  // 异步启动，不阻塞 HTTP 响应
  runBatch(accounts, (p) => { currentProgress = p; })
    .then((p) => { currentProgress = p; })
    .catch((err) => {
      currentProgress = {
        total: 0,
        processed: 0,
        succeeded: 0,
        failed: 0,
        currentEmail: null,
        done: true,
      };
      console.error("Batch failed:", err);
    })
    .finally(() => { running = false; });

  res.json({ started: true });
});

// ── 轮询进度 ────────────────────────────────────────
app.get("/api/status", (_req, res) => {
  res.json(currentProgress ?? {
    total: 0,
    processed: 0,
    succeeded: 0,
    failed: 0,
    currentEmail: null,
    done: true,
  });
});

// ── 结果文件列表 ────────────────────────────────────
app.get("/api/results", (_req, res) => {
  const tokenFiles = existsSync(TOKENS_DIR)
    ? readdirSync(TOKENS_DIR)
      .filter((name) => name.endsWith(".txt"))
      .map((name) => {
        const filePath = resolve(TOKENS_DIR, name);
        const stat = statSync(filePath);
        return {
          name,
          exists: true,
          size: stat.size,
          createdAt: stat.birthtimeMs || stat.mtimeMs,
        };
      })
    : [];

  const rootFiles = ROOT_DOWNLOADS.map((name) => {
    const filePath = resolve(DATA_DIR, name);
    const exists = existsSync(filePath);
    if (!exists) return null;
    const stat = statSync(filePath);
    return {
      name,
      exists,
      size: stat.size,
      createdAt: stat.birthtimeMs || stat.mtimeMs,
    };
  }).filter((file): file is NonNullable<typeof file> => file !== null);

  res.json({
    files: [...tokenFiles, ...rootFiles].sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0)),
  });
});

// ── 下载结果文件 ────────────────────────────────────
app.get("/api/download/:filename", (req, res) => {
  const filename = req.params.filename;
  const tokenFiles = existsSync(TOKENS_DIR)
    ? readdirSync(TOKENS_DIR).filter((name) => name.endsWith(".txt"))
    : [];

  if (tokenFiles.includes(filename)) {
    res.download(resolve(TOKENS_DIR, filename), filename);
    return;
  }

  if (!ROOT_DOWNLOADS.includes(filename)) {
    res.status(404).json({ error: "文件不存在" });
    return;
  }

  const filePath = resolve(DATA_DIR, filename);
  if (!existsSync(filePath)) {
    res.status(404).json({ error: "文件尚未生成" });
    return;
  }
  res.download(filePath, filename);
});

app.listen(3000, "127.0.0.1", () => {
  console.log("MS OAuth Token Helper running at http://localhost:3000");
});