# 共享参考：JumpServer 版本差异（v4 / v5 各版本）

> 面向使用者的按版本指南（能力矩阵、凭据怎么拿、自检）：[`docs/USAGE.md`](https://github.com/yi-nology/jumpserver-mgmt/blob/main/docs/USAGE.md)。

> **2026-12-23 更新**：JumpServer **5.3.0** 已发布，本文件从「v4 与 v5 只差委派方案」
> 升级为**版本矩阵 + 精确 release 探测 + 能力清单**。所有结论对着上游源码核过：
>
> | 来源 | 用途 |
> |---|---|
> | `jumpserver/jumpserver` **v4.10.20 / v4.10.22**（另抽 `v4.10.19`、`v4.10.3` 的 `urls.py`） | v4 端、MCP 资源网关、认证/连接令牌 |
> | `jumpserver/jumpserver` **v5.2.1 / v5.3.0** | 路由与序列化器差异、5.3 Agent / MCP 审计、设置搜索等 |
> | `jumpserver/koko` **v5.3.0**（`pkg/replay/manifest.go`、`pkg/asciinema`） | 5.x V5 录像归档（`.replay.json` + `.part.cast.gz`） |
> | 真机 v5（`10.10.30.41`，`v5.2.1-ce`）与真机 v4（`10.60.64.11`，`v4.10.19-ce`） | 2026-12-23 实测 `/api/v1/settings/public/open/` |
> | 早前真机 v4（`v4.10.20`）与 v5 | §5.6 的实测记录 |
>
> ⚠️ 实测曾推翻两条源码推断（列表端点形状、`perm_account_invalid` 的含义），
> 已保留在 §5.6 —— **协议事实要实测，别抄源码就完事**。

---

## 0. 一句话结论

**核心端点同路径、认证头同形、连接令牌体同形 —— 但「只有委派一项差异」的说法已经过时。**

现在的差异分三层：

| 差异 | v4.10.x | v5.0 – v5.2.x | v5.3.0+ |
|---|---|---|---|
| Chat AI 委派（`X-JMS-AI-Delegation` / `/chat-ai/`） | ❌ 没有 `chat_ai` 应用 | ✅ 有 | ✅ 有 |
| Agent / MCP 审计（`/terminal/agent/audit/*`） | ❌ | ❌ | ✅ 5.3 新增 |
| 个人 MCP 客户端（`/authentication/user-agent-clients/`） | ❌ | ❌ | ✅ 5.3 新增 |
| 会话 / 文件传输的 `category=agent\|user\|unknown` 过滤 | ❌ | ❌ | ✅ 5.3 新增 |
| `login_from` 的 `AG` / `AH`（Agent / Agent initiated） | ❌ | ❌ | ✅ 5.3 新增 |
| 旧版 MCP 资源网关 `/api/v1/resources/` | ✅（4.10.3 起；4.10.19/20/22 受 `MCP_ENABLED` 配置控制） | ❌ 已移除 | ❌ 已移除（Agent / MCP 改由 KoKo `/koko/mcp` + Core OAuth） |
| 设置搜索 / 个人安全凭据概览 / 用户凭据总览（§3.3） | ❌ | ❌ | ✅ 5.3 新增 |
| 录像归档 | 旧 `.cast.gz` | 旧 `.cast.gz` / 分段 | **V5 独立归档**：`.replay.json` + `.N.part.cast.gz`（或 `.mp4`） |

⚠️ 差异的方向是**不对称**的：

- **把 v4 说成 v5 / 把 5.2.1 说成 5.3.0** ⇒ 去调用不存在的路由（委派 401 / Agent 审计 404）
  ⇒ 执行面被踢去慢路径；管理面把 404 误读成「路由坏了」而不是「这个版本没有」。
- **把 v5 说成 v4 / 把 5.3.0 说成 5.2.1** ⇒ 委派被关掉（会话变**宽**：以 API 凭据身份跑），
  5.3 工具被拒（**少功能**，但不会悄悄做错事）。

⇒ 所以：**委派宁紧勿宽**（未知按有处理，见 §4），**新工具宁拒勿错**（未知按「没确认」拒绝）。

---

## 1. 怎么知道部署是哪一版（精确 release）

### 1.1 第一层：一个免认证 GET（正常路径）

```
GET /api/v1/settings/public/open/        # v4 / v5 都是 AllowAny
→ 200 {"INTERFACE": {"version": "v5.2.1-ce", ...}, ...}
```

`INTERFACE.version` 来自部署的 `CURRENT_VERSION` 环境变量（`context_processor.py` 的
`default_interface`）。2026-12-23 实测：

| 真机 | 返回值 |
|---|---|
| v5 堡垒机（`10.10.30.41`） | `v5.2.1-ce` |
| v4 堡垒机（`10.60.64.11`，经 SOCKS） | `v4.10.19-ce` |

协议层用 `ParseRelease` 解析成 `Release{Generation, Major, Minor, Patch, Edition}`：
- 兼容 `v5.3.0` / `v5.3.0-ce` / `v4.10.19-ce` / `5.2.1`（可省 `v`，可带 `-ce`/`-ee` 后缀）；
- **只认 major 4 或 5**；只给 `v5`（没有 minor）不算 release；
- **这个探测不带 `Authorization`**：入口是 AllowAny，但 DRF 先认证再判权限 —— 带一个失效
  token 会把 200 变成 401，而「部署是哪版」不该取决于调用方的凭据。

### 1.2 第二层：回退到代次探测（`CURRENT_VERSION` 为空 / 路径被反代藏了）

问**两条**路径，比它们的答案：

| 路径 | 是什么 |
|---|---|
| `GET /api/v1/chat-ai/runtime-store/` | **v5 注册了 chat-ai 前缀，v4 没有** |
| `GET /api/v1/zzz-jms-version-probe-404/` | **哪一版都没有**（名字故意不可猜） |

| 两条的答案 | 结论 |
|---|---|
| **一样** | **v4**（chat-ai 那条路由不存在） |
| **不一样** | **v5**（路由在，只是被拒或方法不对） |
| 都失败/连不上 | **不知道** ⇒ 按「有这个能力」处理（保窄），**30 秒内不再问** |

⚠️ **为什么不看单个状态码**：v4 的「没这条路由」处理器会回 **500**（实测过），
所以 v4 上 `/api/v1/` 下任何不存在的路径看起来都一样 ⇒ 只能**比**。

⚠️ 回退探测**只能给出代次，给不出 minor release**：此时代次是 v5 但 release 未知，
**5.3 才有的能力是 `unknown`**（不是 present，也不是 absent）。

### 1.3 配置 `JUMPSERVER_VERSION`

| 值 | 含义 | 发请求？ |
|---|---|---|
| `auto`（默认） | 按 §1.1 → §1.2 探测 | 1 次（正常）；回退时多次 |
| `v4` / `v5` | 只给代次；release 未知 ⇒ 5.3 能力 unknown | 0 |
| `v5.3.0` / `v5.2.1-ce` / `v4.10.19-ce` 等 | **精确 release**：能力表按它回答 | 0 |

配置值由 `jmsapi.ValidateVersionSetting` 在启动时校验（fail-closed：`v3`/`v6.0.0` 直接拒载）。
`jms_status` 输出 `version`（代次）、`release`（精确版本）、`edition`（ce/ee）；
两个 `--doctor` 的 `version` 行显示精确版本，**配置值与探测值不一致时是 WARN**，并建议
`set JUMPSERVER_VERSION=<探测到的精确版本>`。

⚠️ **PrivateToken 怎么拿**：两版都**认** `Authorization: Token <key>`，但 v4.10.20-lts / v5.2.1 / v5.3.0 的认证路由都**没有** private-token 端点 ⇒ 在堡垒机主机用 Django shell `u.create_private_token()` / `u.private_token.key`；拿不到就用账号密码登录换 Bearer（`JUMPSERVER_USERNAME`+`JUMPSERVER_PASSWORD`，两版都有）。详见 [`docs/USAGE.md`](https://github.com/yi-nology/jumpserver-mgmt/blob/main/docs/USAGE.md) §1.1。

---

## 2. 能力模型：代码问能力，不问版本

**差异只有一张清单**：kit 的 `pkg/jmsapi/capability.go` 的 `capabilityDecls`。
每行有：`Versions`（哪些代次）+ `Since`（该代次里从哪个 release 起）+ `Cost`（缺了它损失什么）
+ `AbsenceAdvice`（怎么修）。今天有六项：

| Capability | Const | 代次 / Since | 用途 |
|---|---|---|---|
| Chat AI delegation scheme | `CapDelegation` | v5 / `5.0.0` | 一次性委派凭据 |
| Agent / MCP audit API | `CapAgentAudit` | v5 / `5.3.0` | `jms_agent_sessions`、`jms_agent_actions` |
| personal Agent / MCP client inventory | `CapAgentClients` | v5 / `5.3.0` | `jms_agent_clients_list` |
| agent/user log category filter | `CapLogCategory` | v5 / `5.3.0` | `jms_sessions_list` / `jms_file_transfers` 的 `category` |
| personal security overview | `CapSecurityOverview` | v5 / `5.3.0` | `jms_security_overview` |
| user credential overview | `CapUserCredentials` | v5 / `5.3.0` | `jms_user_credentials` |

**三态**（`CapabilityPresent` / `Absent` / `Unknown`），没有折叠布尔：

- 已知 release：按 `AtLeast(Since)` 判，**5.2.1 的 `CapAgentAudit` 是 absent，5.3.0 是 present**；
- 只知代次（`JUMPSERVER_VERSION=v5` 或回退探测）：`Since` 是 X.0.0（委派）可从代次判；
  `Since` 是 5.3.0（少数版本引入）⇒ **Unknown**；
- 探测失败 ⇒ 全部 **Unknown**。

**两个决策**（别混）：

- `MayPresent`（执行面委派凭据用）：**未知算有** —— 「宽但能跑」比「窄但坏」糟；
- `Present`（5.3 只读工具用）：**必须确认有** —— 未知时返回能力拒绝句，不去打一个可能 404 的接口。

调用方的拒绝句/建议句/代价句全部来自 `jmsapi.Reason/Advice/Explain`，两个 doctor 与
管理面工具共用一份；`pkg/arch` 的机械守卫禁止在别处重写「这个部署没有……」的句子，
也禁止 `VersionV4`/`VersionV5` 标识出现在 `pkg/jmsapi` 之外的**控制流**里
（散文里可以提版本号）。

⇒ **加一个版本差异 = 在 `capabilityDecls` 加一行**（必要时带 `Since`），不是去工具层写版本判断。

---

## 3. v5.3.0 对齐清单

### 3.1 新增工具（5 个，管理面 97 → **102**）

| 工具 | 端点（5.3+） | 权限 | 说明 |
|---|---|---|---|
| `jms_agent_sessions` | `/terminal/agent/audit/sessions/` | `terminal.view_agentsession` | Agent / MCP 逻辑会话：谁授权、哪个 client、哪台资产、协议/账号、状态、expires；按用户/资产/状态/client/协议/账号/关键字过滤 |
| `jms_agent_actions` | `/terminal/agent/audit/actions/` | `terminal.view_agentaction`（与 session 审计**独立**） | 一次 Agent 操作：kind（`connect_asset`/`execute_command`/`file_*`/`open_terminal`）、status、时间、`result` 摘要（JSON 文本、截断 + 脱敏） |
| `jms_agent_clients_list` | `/authentication/user-agent-clients/` | `IsValidUser`（**个人视图**） | 调用者自己授权的 MCP 客户端（name/client_id/status/expires_at）；看不到别人 |
| `jms_security_overview` | `/authentication/security-overview/` | `IsValidUser`（个人） | 登录/资产会话数 + access key（含 90 天未用）/temp token/connection token/SSH key/passkey/access token 计数 + MFA 状态 |
| `jms_user_credentials` | `/audits/user-credentials/` | `rbac.view_usercredential` | 每用户的 SSH key / access key / passkey 启用与总数、是否有 private token；支持 search/is_active/tokenless_only |

五个工具在非 5.3 上**先问能力再拒绝**（不碰端点），403 是错误不是空列表。

Agent 审计过滤补充：两个审计工具都支持 `org_id` / `since`（日期；读不出来就拒绝，不当作无过滤）；
`asset` 命名的资产已从清单删除时（`ErrAssetNotFound`）按审计行自带的 `asset_name`/`asset_address`
回退匹配并在 `note` 说明 —— 与 `jms_file_transfers`/`jms_asset_evidence` 同一规则。

### 3.2 既有工具的 5.3 扩展

- `jms_sessions_list` 增 `category=agent|user`：服务端带 `?category=` 缩小窗口，
  本地再按 `login_from=AG` 过滤（**`AH` = Agent initiated 的人类终端，算 user** —— 与
  5.3 的 `filter_category` 一致：`user` 只排除 `AG`）。非 5.3 给出能力拒绝，不发这个参数。
- `jms_file_transfers` 增 `category=agent|user|unknown`：对应 `/audits/ftp-logs/?category=`
  （按来源会话的 `login_from` 是否 `AG` 分类；`unknown` 是会话引用缺失/坏掉的日志）。
  FTP 行本身不带来源会话的 `login_from`，所以这一项只能在服务端过滤 —— 非 5.3 拒绝而不发。
- `jms_status` 增 `version` / `release` / `edition` 字段（描述早就说查 version，之前没给）。
- **V5 录像归档**：5.3 的 KoKo 写 `<id>.replay.json` 清单 + `<id>.0.part.cast.gz`（asciicast）
  或 `.0.part.mp4`（视频）。`jms_session_replay` 现在：
  - 兼容旧 `.cast.gz`；
  - 识别 V5 清单与 `.part.cast.gz` 分段，**按 tar 顺序拼接全部段**（每段 gzip 按魔数识别，
    重复的 asciinema header 自动跳过）；
  - 对 `type=mp4` 的录像明确报「MP4 视频归档，终端文本只支持 asciicast」，
    不再含糊地说「没有 `.cast.gz`」。
- **分页夹断修复**（kit `listAll`）：5.3 Agent 审计端点 `page_max_limit=100`，旧 walker 以
  1000 为页大小，收到 100 行就误判「读完」。现在服务端报的 `count` 大于已读行数时，
  按**实际返回行数**推进 offset 继续读（重复 key 即停，防止忽略 offset 的端点死循环）。

### 3.3 5.3 新增但**尚未**包成工具的端点

| 端点 | 为什么没包 |
|---|---|
| `GET /settings/setting/search/` | 系统设置搜索的**定义目录**（本地化标签/帮助，不含当前值）；对「改配置」类查询价值有限 |

（`/authentication/security-overview/` 与 `/audits/user-credentials/` 已分别包成 `jms_security_overview` / `jms_user_credentials`，见 §3.1。）

### 3.4 5.3 的非 API 变化（可能影响排查口径）

- Chen / Kael / Lion 合并进 KoKo 容器，单独 Celery 移除，Chen 路径移到 `/koko/chen`
  （管理面/执行面走 koko 2222 的连接不受影响，但日志/监控路径变了）。
- Web 代理默认禁止回环/链路本地/云元数据/Core 地址和非 Web 端口（`allowed_urls` 可放行）；
  这不是本仓工具的路径，但排查「网站资产打不开」时要想到。
- SQL / Redis / MongoDB CLI 会话统一执行命令过滤与复核；SSH 命令 ACL 识别 shell 包装器里的受限命令
  （行为变化，不需要改 API）。
- 服务端 PDF 导出旧路由移除（本仓未使用）。
- 5.3 审计保留策略同样受 `TERMINAL_SESSION_KEEP_DURATION` 影响（Agent 审计记录也会清理）。

---

## 4. 认证与连接令牌（v4 / v5 一致的部分）

### 4.1 PrivateToken

```
Authorization: Token <PrivateToken>
```

v4 的 `PrivateTokenAuthentication` 就是 DRF 的 `TokenAuthentication`（`model=PrivateToken`），
**同一个头在两版是同一个意思**。⚠️「v5 砍掉了 AccessKey/Bearer」说的是 v5，不是 v4。
⚠️ **v4 没有 PrivateToken 的 API 出口**：v4 上要在堡垒机上用 ORM 取/建 PrivateToken；
拿不到时用下面的登录凭据。

另一种凭据（**两版都有**）：

```
POST /api/v1/authentication/auth/   {"username":"...","password":"..."}
  → 200 {"token":"<不透明令牌>","keyword":"Bearer"}
  → 200 {"error":"mfa_required","msg":...}   ← 要二次因子（注意是 200，不是 401）
```
`POST /api/v1/authentication/mfa/challenge/ {"type":"otp","code":"<TOTP>"}`。

⚠️ Bearer token 会过期（PrivateToken 不会）⇒ 长跑进程必须能续；401 重发**只对读**。
⚠️ MFA 靠 Django session，挑战端点从 `request.session` 读 `user_id`/`auth_password`/`auth_mfa`
⇒ 登录种下的 cookie 必须带到挑战那一步，而**普通客户端不能带 cookie**（会被认成 session 用户）
⇒ 两条路径用两个 HTTP client（`jmsapi` 已这样做）。

### 4.2 连接令牌

```json
{"asset":"<资产UUID>","account":"<账号UUID>","protocol":"ssh","connect_method":"web_cli"}
```
两版同形。v4 的 `get_asset_accounts_by_alias`：UUID 按 id 查，否则按 name 查；而普通账号的
`alias == id` ⇒ 发 UUID 两版都通。只有动态账号（`@USER` / `@INPUT`）在两版有差别；本仓挑真实账号。

### 4.2.1 本服务不消费的认证方式

- **SSH 公钥**：只能登 koko(2222)（执行面的 `JMS_KOKO_USER` + `JMS_KOKO_KEY`），**不是** REST 凭据 —— 两版
  `REST_FRAMEWORK.DEFAULT_AUTHENTICATION_CLASSES` 里只有 Service/Signature(AK/SK)/PrivateToken/AccessToken/
  OAuth2/Session（v5 另有 ChatAI 委派），没有公钥认证。
- **AccessKey / API Key（AK/SK，HTTP Signature）**、**OAuth2 / AccessToken / Session**：JumpServer 有，本服务不用；
  AK/SK 不是 PrivateToken，别填进 `JUMPSERVER_TOKEN`。

### 4.3 v4 登录与权限的坑（2026-10-31 真机实测，仍适用）

- v4 的「没这条路由」处理器会 500（弱口令触发 `PasswordTooSimple` 时也可能 500）——
  版本探测因此要比两条路径，不读单个状态码。
- koko 注册窗口：`SECURITY_SERVICE_ACCOUNT_REGISTRATION=auto` 只在 core 启动后 300 秒内允许注册；
  小部署要设成 `true` 并重建容器。
- `koko.yml` 的 `CONFIG_SAFE_FILE` 不要把 `BOOTSTRAP_TOKEN` 抹成 `****`。
- `perm_account_invalid: Account not found` 在 v4 上**同时**表示「账号字段不对」与
  「账号存在但没人被授权用这个资产」—— 后者才是常见那一个。
- SSH 账号 ≠ 堡垒机账号（`opsuser` 可能只在宿主机有，JumpServer 里没有）；
  v4 超管是 `system_roles` 里有 SystemAdmin（只设 `role='Admin'` 仍 403）；
  koko 登录用的 SSH 公钥两版都登记在 **SSHKey 表**（v4.10.19 / v5.2.1 的 `check_public_key` 都遍历 `self.ssh_keys`，v4 也有 `POST /authentication/ssh-key/`），**不**读 `User.public_key` 字段；且 koko 只接 `ssh-rsa`。

---

## 5. 两版一致 / 两版差异对照

### 5.0 一致的（v5 的坑表照用）

| | 一致？ | 出处 |
|---|---|---|
| API 前缀 `/api/v1/` | ✅ | 两版 `apps/jumpserver/urls.py` |
| 核心端点表（资产/账号/授权/标签/命令过滤/会话/作业/审计/RBAC…） | ✅ 逐条同路径 | 各 app `api_urls.py` |
| 认证头 `Authorization: Token <key>` | ✅ | v4 `backends/drf.py` |
| 连接令牌 body | ✅ | v4 `connection_token.py` |
| 资产详情 `accounts` / 平台嵌套对象 / 节点 `full_value` | ✅ | v4 serializers |
| 列表端点可能是裸数组 | ✅（实测 v4 也裸数组） | v4 实测 |
| 作业 API 不返 stdout | ✅ | 两版 `JobExecutionSerializer` |
| 收据/复制/多对多 envelope 形状（命令过滤器等） | ✅ | 同源血缘（v5 坑表） |
| 创建用户强制 email、SSH 公钥只属调用者 | ✅ | v4 serializers |

⇒ v5 坑表（`v5-api-traps.md`）在 v4 上照用 —— 这些不是版本差异，是这套 API 的形状。

### 5.1 版本探测的实测（2026-12-23 / 2026-10-31）

```
# 2026-12-23 真机（生产两套）
GET http://10.10.30.41/api/v1/settings/public/open/         → 200 INTERFACE.version = "v5.2.1-ce"
GET https://10.60.64.11/api/v1/settings/public/open/ (SOCKS) → 200 INTERFACE.version = "v4.10.19-ce"

# 2026-10-31 真机（回退探测的两条路径）
# v5 (192.0.2.41): chat-ai/runtime-store/ -> 401; zzz-jms-version-probe-404/ -> 404
# v4 (192.0.2.21): chat-ai/runtime-store/ -> 500; zzz-jms-version-probe-404/ -> 500
```

⚠️ 版本探测的绝对状态码会飘（v4 上实测过 500/500 与偶发 404）⇒ 回退路径只比「两条是否相同」。
⚠️ Live v4 的 livetest 在 `internal/repository/livetest/v4_test.go`（门控真调）；
2026-10-31 实测：端点表全通、探测判 v4、委派 absent、账号 UUID 连接令牌成功、登录换 Bearer、执行面真跑命令。

### 5.2 v4 才能用的 MCP 网关（v5 已移除）

`/api/v1/resources/`、`/api/v1/resources/<resource>/`、`/api/v1/resources/<resource>/<pk>/`
是 v4.10.x 的聚合资源代理（v4.10.3 已存在；4.10.19/20/22 受配置 `MCP_ENABLED` 控制）。
v5 的 `urls.py` 没有这组路由；5.3.0 的 Agent / MCP 改成 **KoKo `/koko/mcp`（Streamable HTTP）+
Core OAuth 2.1**（`/core/auth/agent/*`、`/.well-known/oauth-authorization-server`、
`/api/v1/terminal/agent/*` 组件与审计路由）。本仓不调用 v4 的 `/resources/`；
它在这里记录，是为了说明「两版端点表相同」这句话的边界。

### 5.3 5.3.0 Agent / MCP 审计响应里值得注意的字段

- 会话行：`id, user_id, user_display, org_id, client_id, asset_id, asset_name, asset_address,
  account, account_name, protocol, status, status_display, terminal_session_id, date_created, date_expires`。
- 操作行：`action_data()` 的字段 + 上下文 + `kind_display/user_display/terminal_session_id`；
  `result` 是结构化对象（命令输出/错误），本仓把它压成 ≤1200 字符的脱敏 JSON 文本。
- **两个列表权限独立**：`terminal.view_agentsession` 与 `terminal.view_agentaction`；
  403 不能当空列表。列表每页最多 100（见 §3.2 的分页修复）。

### 5.4 版本兼容的对外口径

- 管理面 **102 个工具**：97 个核心工具在 v4 / v5 都能用；5 个 5.3 工具（`jms_agent_sessions` /
  `jms_agent_actions` / `jms_agent_clients_list` / `jms_security_overview` / `jms_user_credentials`）
  + `category` 过滤只在 **5.3.0+** 可用（其他版本按能力清单给出拒绝句）。
- 执行面 **19 个工具（无 REST 凭据 18）**：v4 / v5 都能用；委派在 v4 上关闭（会话以 API 凭据身份跑）。

---

## 6. 怎么再起一台 v4 / 怎么复验

`script/stand-up-v4.sh <host>`（注册窗口、safe config、强制重建、下载并发四个坑都填好）。
装完设强口令，然后：

```
JMS_TEST_V4_URL=http://<host> JMS_TEST_V4_USERNAME=admin JMS_TEST_V4_PASSWORD='<强口令>' \
  go test ./internal/repository/livetest/ -run V4 -v
```

临时超管（验完即删，见旧笔记）：`u.role='Admin'` + `u.system_roles.set(admin.system_roles.all())` +
`u.set_password(...)` + `Default` 组；还要单独给它资产授权（带账号名），否则连接令牌
`perm_account_invalid`。

---

## 7. 维护差异的规矩（改代码前必读）

1. **差异只有一张清单**：`jumpserver-kit/pkg/jmsapi/capability.go` 的 `capabilityDecls`。
   加一个版本差异 = 加一行（`Versions` + `Since` + `Cost` + `AbsenceAdvice`）。
2. **代码问能力，不问版本**：`c.State(ctx, jmsapi.CapX)`（三态）/ `Present` / `MayPresent`。
   工具层禁止出现 `VersionV4`/`VersionV5` 标识做控制流（`pkg/arch` 机械守卫会红）。
3. **措辞只有一份**：`jmsapi.Reason/Advice/Explain` 与 `VersionRowFor`；
   不许在 doctor/工具里用自己的话重述「这个部署没有……」。
4. **新能力必须带门控**：5.3 只读工具在调用端点前先 `requireCapability`（`handler/agent.go`）；
   守卫的 `SchemeCalls` 只列**呈现委派凭据**的函数，读工具的门控由能力检查 + 测试钉住。
5. **守卫自证**：`python3 script/mutate-version-guard.py`（有 canary）、三仓
   `go test ./internal/arch/`、`check_tool_docs.py --count 102`。
