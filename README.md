# Microsoft OAuth Token Helper

一个用于合法 Microsoft/Outlook 邮箱账号首次 OAuth 授权并导出 `refresh_token` 的批量辅助脚本。

推荐仓库名：

```text
ms-oauth-token-helper
```

推荐仓库描述：

```text
Microsoft/Outlook OAuth refresh token helper with PKCE, resumable state, and safe retry controls.
```

## 功能

- 使用 Microsoft OAuth2 Authorization Code + PKCE 流程获取 `refresh_token`
- 支持批量账号输入，但默认每次只处理 1 个账号，降低风控风险
- 自动跳过已成功账号，支持断点续跑
- 记录结构化状态文件，便于排查失败原因
- 处理常见微软登录后续页面：授权确认、保持登录、安全信息跳过、通行密钥页面
- 输出邮箱管理系统常用导入格式：`client_id----refresh_token`

## 合规边界

本脚本只用于你有权访问的账号授权，不包含也不会实现以下能力：

- 验证码绕过
- 2FA 绕过
- 代理轮换
- 自动解除微软风控
- 隐藏自动化特征

如果微软要求人工验证，需要先手动完成或跳过该账号。

## 环境要求

- Windows
- Node.js 18+
- Google Chrome
- 一个已注册好的 Azure 应用 Client ID

## Azure 应用配置

在 Azure Portal 创建或检查应用注册：

1. 打开 Azure Portal
2. 进入 `App registrations / 应用注册`
3. 新建应用，账户类型选择：

   ```text
   Accounts in any organizational directory and personal Microsoft accounts
   ```

4. `Authentication / 身份验证` 中添加 Redirect URI：

   ```text
   http://localhost
   ```

5. 推荐添加到：

   ```text
   Mobile and desktop applications
   ```

6. 开启：

   ```text
   Allow public client flows
   ```

7. 不需要创建 `client_secret`

## 安装

```bash
npm install
```

## 配置

复制 `.env.example` 为 `.env`：

```bash
copy .env.example .env
```

然后填写你的 Azure 应用 Client ID：

```env
MS_CLIENT_ID=00000000-0000-0000-0000-000000000000
```

## 准备账号文件

创建：

```text
data/accounts.txt
```

每行一个账号：

```text
user1@outlook.com----password1
user2@hotmail.com----password2
```

也支持 tab 分隔。空行和 `#` 开头的注释行会被忽略。

## 运行

先 dry-run 看本次会处理哪些账号：

```bash
npm start -- --dry-run
```

正式运行：

```bash
npm start
```

默认每次只处理 1 个账号。批量处理需要显式指定数量：

```bash
npm start -- --max-accounts 3
```

重试失败账号：

```bash
npm start -- --retry-failed --max-attempts 30 --max-attempts-per-day 30
```

## 输出文件

成功后会写入：

```text
data/tokens-import.txt
```

格式：

```text
client_id----refresh_token
```

这个文件就是导入邮箱管理系统通常需要的格式。

同时也会保留兼容格式：

```text
data/tokens-out.txt
```

格式：

```text
email----password----client_id----refresh_token
```

## 敏感文件

以下文件包含账号、密码、refresh token 或运行截图，已经被 `.gitignore` 忽略，不要提交：

```text
.env
data/
node_modules/
```

尤其注意：

- `data/accounts.txt` 包含账号密码
- `data/tokens-import.txt` 包含 refresh token
- `data/tokens-out.txt` 包含明文密码和 refresh token
- `data/debug-*.png` 可能包含邮箱或登录页面信息

## 常用参数

| 参数 | 说明 | 默认 |
| --- | --- | --- |
| `--dry-run` | 只显示本次会处理哪些账号，不启动浏览器 | false |
| `--max-accounts N` | 本次最多处理 N 个账号 | 1 |
| `--retry-failed` | 允许重试失败或冷却中的账号 | false |
| `--cooldown-minutes N` | 临时失败后的冷却时间 | 60 |
| `--max-attempts N` | 单账号总尝试次数上限 | 2 |
| `--max-attempts-per-day N` | 单账号每日尝试次数上限 | 1 |

## 常见登录页面处理

脚本会自动处理以下常见页面：

- `Stay signed in? / 保持登录状态?`
- `Permissions requested / 授权确认`
- `Let's protect your account / 保护账号信息`
- `正在设置密钥` 页面中的 `下一步`
- Windows 安全中心 `保存通行密钥` 弹窗中的 `取消`

如果遇到验证码、2FA、账号锁定、强制人工验证，脚本会停止该账号并记录失败原因。

## 失败排查

失败信息会记录在：

```text
data/errors.txt
data/ms-token-state.json
```

失败截图会保存在：

```text
data/debug-*.png
```

常见失败类型：

| 类型 | 含义 |
| --- | --- |
| `credential_invalid` | 密码错误或账号登录失败 |
| `rate_limited` | 微软限制登录尝试 |
| `manual_verification_required` | 需要验证码、2FA 或人工验证 |
| `oauth_config_error` | Azure 应用配置错误 |
| `network_error` | 网络或页面加载超时 |
| `page_changed` | 微软页面结构变化，需要更新状态机 |
| `token_exchange_error` | 授权码换 token 失败 |

## 开发验证

运行测试：

```bash
npm test
```

构建检查：

```bash
npm run build
```

## 推荐提交前检查

```bash
git status --short --ignored
git check-ignore -v .env data/accounts.txt data/tokens-import.txt data/tokens-out.txt
npm test
npm run build
```

确认 `.env` 和 `data/` 都处于 ignored 状态后再提交。
