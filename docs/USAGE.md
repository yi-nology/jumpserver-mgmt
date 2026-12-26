# JumpServer 管理面 MCP 服务使用指南（按 JumpServer 版本）

> 适用版本：`jumpserver-mgmt` **v0.24.3**（底座 `jumpserver-kit` v0.23.2）。
> MCP 服务器名 `jumpserver`，工具前缀 `jms_*`，共 **102 个工具**。
> 接线 / 环境变量 / 故障对照见 [`CONFIGURATION.md`](CONFIGURATION.md)；
> 源码级差异与实测记录见 [`../skills/jumpserver-ops/references/version-compat.md`](../skills/jumpserver-ops/references/version-compat.md)。

**先看结论**：支持 JumpServer **v4.10.x、v5.0 – v5.2.x、v5.3.0+**。

- **97 个核心工具**在三个版本上都能用；
- **5 个 Agent / MCP 审计与凭据概览工具**（`jms_agent_sessions` / `jms_agent_actions` /
  `jms_agent_clients_list` / `jms_security_overview` / `jms_user_credentials`）
  与 `jms_sessions_list` / `jms_file_transfers` 的 `category` 过滤**只在 5.3.0+ 可用**；
- **Chat AI 委派**只在 **v5** 可用（v4 没有 `chat_ai` 应用）；
- **PrivateToken**：两版都**认**（`Authorization: Token <key>`），但两版都**没有创建 / 读取它的 API**
  ⇒ 从堡垒机主机（Django shell）签发，或者改用**账号密码登录换 Bearer**（见 §1.1）。

---

## 1. 按 JumpServer 版本看：能力与凭据

| 能力 | v4.10.x | v5.0 – v5.2.x | v5.3.0+ |
|---|---|---|---|
| 核心工具（97 个） | ✅ | ✅ | ✅ |
| 5 个 5.3 工具 | ❌ 按能力拒绝 | ❌ 按能力拒绝 | ✅ |
| 会话 / 文件传输的 `category=agent\|user\|unknown` 过滤 | ❌ | ❌ | ✅ |
| `login_from` = `AG`（Agent）/ `AH`（Agent initiated） | ❌ | ❌ | ✅ |
| Chat AI 委派（`jms_delegation_*`、委派身份调用） | ❌ | ✅（配了 `JMS_DELEGATION_SECRET` 时） | ✅ |
| V5 录像归档（`.replay.json` + `.N.part.cast.gz`） | 不产生 | 不产生 | 由 5.3 KoKo 写入，`jms_session_replay` 可拼接解析 |
| 旧 MCP 资源网关 `/api/v1/resources/` | 有（受 `MCP_ENABLED` 控制） | 已移除 | 已移除 |

本服务**不调用** v4 的 `/api/v1/resources/`，列出来只是为了说明「端点表两版一致」的边界。

### 1.1 凭据：PrivateToken 到底能不能拿到？

**两版都认 PrivateToken**：v4 注册的 `PrivateTokenAuthentication` 就是 DRF 的
`TokenAuthentication`（`model=PrivateToken`），与 v5 的 `Authorization: Token <key>` 同义。

**但两版都没有「创建 / 读取 PrivateToken」的 API**：核对过 v4.10.20-lts、v5.2.1、v5.3.0 的
`apps/authentication/urls/api_urls.py`，都没有 `private-token` 路由
（只有 access-keys / temp-tokens / connection-token / ssh-key / access-tokens 等）。
JumpServer 官方 REST API 文档给的拿法是在堡垒机主机上走 Django shell：

```bash
docker exec -it jms_core /bin/bash
cd /opt/jumpserver/apps
python manage.py shell
from users.models import User
u = User.objects.get(username='ai')
u.create_private_token()      # 已存在时是 get_or_create
u.private_token.key           # 这就是 JUMPSERVER_TOKEN 的值
```

也可以直接用模型（与 `docs/JUMPSERVER-API-NOTES.md` 一致）：

```python
from users.models import User
from authentication.models import PrivateToken
u = User.objects.get(username='ai')
print((PrivateToken.objects.filter(user=u).first() or PrivateToken.objects.create(user=u)).key)
```

- PrivateToken **不过期**（v5 移除的是 `AccessKeyAuthentication` 那条老路，不是这个）。
- v5.3 的「审计 → 用户凭据」页面只显示私有令牌**是否存在、创建时间、最近使用**，
  **不显示明文 key**。
- ⚠️ **别把 API Key 当 PrivateToken**：v5 UI 的「API Key / API 授权」页建的是
  AccessKey（AK/SK，HTTP Signature 签名），v4 的「API 密钥」同名；它们都**不是**
  本服务消费的 `Authorization: Token` / `JUMPSERVER_TOKEN`。

**拿不到 PrivateToken 时**（v4 部署最常见）：用**账号密码登录换 Bearer token** ——
v4 与 v5 都注册了 `POST /api/v1/authentication/auth/`：

| 环境变量 | 说明 |
|---|---|
| `JUMPSERVER_USERNAME` + `JUMPSERVER_PASSWORD` | 登录换 `Authorization: Bearer <token>`；密码优先读 `~/.config/jumpserver-mgmt/password`（0600），环境变量是退路 |
| `JUMPSERVER_OTP` | 部署要求 MFA 时用的 base32 TOTP 密钥（没有会明说「部署要二次因子、没配 TOTP」） |

- Bearer 会过期：进程记住并续期，**401 只对读请求换一次重发**；写请求拿到 401 直接报错。
- 两种凭据都配时 **`JUMPSERVER_TOKEN` 赢**（它不过期）—— 两个 `--doctor` 都会报 `api_token` 一行。
- 管理面**必须**有一种凭据，否则启动直接失败。

| 你的部署 | 建议用哪种凭据 |
|---|---|
| v5（已有 / 能上主机 shell 拿 PrivateToken） | `JUMPSERVER_TOKEN`（不用续期，最省事） |
| v4（没有 PrivateToken 或不想动主机） | `JUMPSERVER_USERNAME` + `JUMPSERVER_PASSWORD`（+ `JUMPSERVER_OTP`） |
| 任意版本、运维已给了一枚 PrivateToken | `JUMPSERVER_TOKEN`（v4 同样认） |

### 1.2 Chat AI 委派（只有 v5 有）

- 需要 `JMS_DELEGATION_SECRET`（堡垒机的 `CHAT_AI_DELEGATION_SECRET`，64 字节）、
  `JMS_DELEGATION_USER_ID`（管理面默认自动查 `username=ai`）、`JMS_DELEGATION_ORG_ID`（默认 `DEFAULT`）。
- secret 推荐放 `~/.config/jumpserver-mgmt/delegation.key`（0600）；查找顺序：
  `JMS_DELEGATION_SECRET` → `~/.config/jumpserver-mgmt/delegation.key` →
  `~/.local/etc/jumpserver-mgmt/delegation.key`。
- 委派凭据：一次性、60 秒内有效、绑定「方法 + 路径 + query + body」；**不额外授权**（走正常 RBAC）；
  堡垒机侧身份是 `JMS_DELEGATION_USER_ID` 指向的用户，**不是** token 的所有者。
- v4 没有 `chat_ai` 应用 ⇒ 委派关闭，会话/调用以 API 凭据身份进行（`--doctor` 的 `delegation` 一行会 WARN）。
- 自检：`jms_delegation_status`（配好了吗）、`jms_delegation_probe`（只读，逐条看堡垒机怎么拒）。

### 1.3 其他接入方式：SSH 公钥 / API Key / OAuth2

JumpServer 自身的认证入口比本服务支持的两种多。先把边界说清楚（对着 v4.10.19 / v4.10.20-lts、
v5.2.1 源码核过）：

| JumpServer 的认证方式 | v4 | v5 | 本服务（管理面）是否支持 | 说明 |
|---|---|---|---|---|
| **PrivateToken** → `Authorization: Token <key>` | ✅ 认 | ✅ 认 | ✅ 支持 | `JUMPSERVER_TOKEN`；两版都没有签发/读取 API（见 §1.1） |
| **账号密码登录 → Bearer**（`POST /api/v1/authentication/auth/`） | ✅ | ✅ | ✅ 支持 | `JUMPSERVER_USERNAME` + `JUMPSERVER_PASSWORD`（+ `JUMPSERVER_OTP`） |
| **SSH 公钥**（koko 2222 终端登录） | ✅ | ✅ | ❌ 不是 REST 凭据；**执行面**用它（`JMS_KOKO_KEY`） | 见 §1.4。DRF 的认证类里**没有**公钥认证 ⇒ 不能拿 SSH 公钥去调 API |
| **AccessKey / API Key**（AK/SK，HTTP Signature） | ✅ | ✅ | ❌ 不支持 | JumpServer 的 DRF 注册了 `SignatureAuthentication` / `ServiceAuthentication`；UI 上叫「API Key」（v5 设置里另有「API 授权」页）。它**不是** PrivateToken —— 别把它填进 `JUMPSERVER_TOKEN` |
| **OAuth2 / AccessToken / Session** | ✅ | ✅ | ❌ 不支持 | 服务只消费 `Token` 头与登录换来的 `Bearer` |

- 核对依据：`apps/jumpserver/settings/libs.py` 的 `REST_FRAMEWORK.DEFAULT_AUTHENTICATION_CLASSES`
  在两版里只有 ServiceAuthentication / SignatureAuthentication / PrivateTokenAuthentication /
  AccessTokenAuthentication / OAuth2Authentication / SessionAuthentication（v5 多一个 ChatAI 委派），
  **没有** SSH 公钥认证。
- 所以管理面的 REST 凭据只有两种可用形态：**PrivateToken** 或 **账号密码登录换 Bearer**。

### 1.4 SSH 公钥接入（koko 登录，执行面用）

SSH 公钥不是给管理面 REST 用的，是给**执行面**登录 koko(2222) 用的：拿对应的 RSA 私钥
（`JMS_KOKO_KEY`）以 `JMS_KOKO_USER` 登录，再开会话。两版的公钥校验都读 **SSHKey 表**
（v4.10.19 / v5.2.1 的 `apps/users/models/user/_auth.py` 里 `check_public_key` 都是遍历
`self.user_ssh_keys` → `self.ssh_keys.filter(is_active=True)`），**不**读 `User.public_key` 字段。

1. **生成 RSA 密钥**（只接受 `ssh-rsa`；ed25519 会被 koko 静默拒绝，看起来像权限问题）：

   ```bash
   ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa
   cat ~/.ssh/id_rsa.pub
   ```

2. **把公钥登记到堡垒机用户**（执行面登录用的那个，比如 `ai`）：

   - 走本服务（管理面）：`jms_user_sshkey_add {"user":"ai","public_key":"ssh-rsa AAAA... comment","confirm":true}`
     —— 它写 `POST /api/v1/authentication/ssh-key/`（SSHKey 表），v4 / v5 同一路径。
     ⚠️ 这个 API **只能给调用凭据属主**登记（两版都没有跨用户端点）；要给别人登记用
     v5 的 `JMS_DELEGATION_USER_ID` 委派，或者在堡垒机 UI 上操作。
   - 走堡垒机 UI：个人设置 → SSH 公钥 → 粘贴（v4 / v5 都有）。
   - ⚠️ **不要**去 PATCH `User.public_key`：返回 200、`can_public_key_auth=true`，但 koko 登录不认。

3. **执行面接线**：`JMS_BASTION_HOST`、`JMS_KOKO_USER=ai`、`JMS_KOKO_KEY=~/.ssh/id_rsa`（私钥权限 600）。

4. **验证**：`jumpserver-exec --doctor` 的 `koko_login` 行 OK、`key_type` 为 `ssh-rsa`；
   或会话里 `jmsx_reachable {"asset":"<资产名>"}` → `reachable: true`。

想把 §1.1 的 PrivateToken 签出来，也可以 SSH 公钥登录**堡垒机宿主机**（操作系统的 SSH 公钥，
不是 JumpServer 的 koko 登录）：把公钥加到宿主机 `~/.ssh/authorized_keys`，`ssh <ops-host>` 之后
`docker exec -it jms_core /bin/bash` 再跑 `manage.py shell`（§1.1 的命令）。

---

## 2. 版本是怎么判定的（以及怎么自己指定）

| `JUMPSERVER_VERSION` | 行为 | 发探测请求？ |
|---|---|---|
| `auto`（默认） | 先免认证 `GET /api/v1/settings/public/open/` 读 `INTERFACE.version`（如 `v5.2.1-ce` / `v4.10.19-ce`）；失败回退「代次双探测」（比较 `chat-ai/runtime-store/` 与一个必然 404 的路径，相同 ⇒ v4，不同 ⇒ v5） | 正常 1 次；回退多次 |
| `v4` / `v5` | 只给代次，release 未知 ⇒ 5.3 专属能力是 `unknown` | 0 |
| `v5.3.0` / `v5.2.1-ce` / `v4.10.19-ce` 等 | 精确 release，能力表按它回答 | 0 |

非法值（`v3`、`v6.0.0` 等）启动即拒（fail-closed）。
代码**问能力，不问版本**：唯一差异清单是 `jumpserver-kit/pkg/jmsapi/capability.go`，共 6 项：

| 能力键（`capabilities`） | 起点 | 缺了会怎样 |
|---|---|---|
| `chat_ai_delegation` | v5 / 5.0.0 | 没有委派凭据，会话以 API 凭据身份跑 |
| `agent_mcp_audit` | v5 / 5.3.0 | `jms_agent_sessions` / `jms_agent_actions` 按能力拒绝 |
| `agent_mcp_clients` | v5 / 5.3.0 | `jms_agent_clients_list` 按能力拒绝 |
| `agent_log_category` | v5 / 5.3.0 | `category` 过滤按能力拒绝（不发这个参数） |
| `security_overview` | v5 / 5.3.0 | `jms_security_overview` 按能力拒绝 |
| `user_credentials` | v5 / 5.3.0 | `jms_user_credentials` 按能力拒绝 |

三态是 **present / absent / unknown**（没有折叠成布尔）：

- 5.3 只读工具要求 **确认 present** 才调；`unknown`（如只配了 `JUMPSERVER_VERSION=v5`、或回退探测只知代次）
  ⇒ 先拒绝，不去打可能 404 的端点。**拒绝不是 403，也不是空列表**，是能力拒绝句。
- 委派凭据的判断用 `MayPresent`：**未知按有**（宁可多试一次慢路径，也不悄悄把会话变宽）。

---

## 3. 自检与排障

### 3.1 先跑 doctor

```bash
jumpserver-mgmt doctor      # 等价于 --doctor
```

退出码：`0` 正常（可能有 WARN）、`1` 有问题（看 FAIL 行）、`2` 用法错误；`--help` 退出码是 `0`。

看这几行：

| 行 | 说明 |
|---|---|
| `version` | `v5.2.1-ce (detected)` 这类精确 release；配置值与探测值不一致时是 WARN，并建议 `set JUMPSERVER_VERSION=<探测到的精确版本>` |
| `capabilities` | 六个能力的三态，例：`chat_ai_delegation=present agent_mcp_audit=absent ...`；unknown 时 WARN 并建议固定 `JUMPSERVER_VERSION` |
| `identity` | 当前凭据对应的用户（401 ⇒ 凭据不对；403/404 不应被读成凭据被拒） |
| `delegation` | 没有 `JMS_DELEGATION_SECRET` 时 WARN（v4 上是预期状态） |
| `assets_without_*` / `permissions_without_*` | 静默失败：资产缺协议 / 缺账号、授权没授账号或成员 |

### 3.2 会话里怎么看

- `jms_status`：`auth_ok`、`version`、`release`、`edition`、`capabilities`（三态 map）、资产统计。
- `jms_doctor`：更细的配置体检（含 `capabilities` 行）。
- 递进顺序：`jms_status` → `jms_doctor` → `jms_assets_list`。

### 3.3 常见症状对应

| 症状 | 多半是什么 |
|---|---|
| 启动即报 `JUMPSERVER_URL is required` | 没配地址（不要带 `/api/v1`、不要结尾斜杠） |
| 启动即报 `a credential is required` | 既没配 `JUMPSERVER_TOKEN`，也没配 `JUMPSERVER_USERNAME` |
| 全部调用 401 | PrivateToken 错 / 被刷新了，或登录密码错；换 PrivateToken 或重新核对密码 |
| 某个 5.3 工具被拒，说这个部署没有该能力 | 版本不是 5.3.0+，或版本未知（只配了 `v5`）⇒ 配精确 release 或升级堡垒机 |
| v4 上报 `perm_account_invalid` | 在 v4 上它**同时**表示「账号字段不对」与「没人被授权用这个资产」（后者更常见） |
| 新登记的公钥登不上 | 公钥没进 SSHKey 表（两版都读 `ssh_keys`，PATCH `User.public_key` 不算）或不是 `ssh-rsa`（koko 只接 RSA，ed25519 被静默拒绝） |
| v4 上超管仍 403 | v4 超管要有 `system_roles` 里的 SystemAdmin（只设 `role` 不够） |

更多 v4 / v5 的坑与实测记录见 [`../skills/jumpserver-ops/references/version-compat.md`](../skills/jumpserver-ops/references/version-compat.md)
与 [`../skills/jumpserver-ops/references/v5-api-traps.md`](../skills/jumpserver-ops/references/v5-api-traps.md)。

---

## 4. 使用铁律

1. **一切写操作要 `confirm=true`**（删资产、删授权、改密码等不可逆操作的后果写在工具 description 里）。
2. **只读模式**：`JMS_READ_ONLY=true` ⇒ 管理面 29 个写工具在执行前被结构性拒绝。
3. **工具数恒为 102**（管理面），与有没有凭据无关；缺凭据是调用失败，不是工具变少。
   （执行面相反：没有 REST 凭据时是 18 个，见执行面仓的 `docs/USAGE.md`。）
4. **列表工具的行在 `items` 里**：`{count, total, truncated, items[], note?}`。
5. **资产引用必须精确匹配**（地址 / 名称 / UUID；`node` 匹配不到 `node-071`）。
6. **AI 访问机器一律经堡垒机**，不接受直连 SSH。

---

## 5. 相关文档

| 文档 | 内容 |
|---|---|
| [`CONFIGURATION.md`](CONFIGURATION.md) | 环境变量完整表、接线、资产上线流程、故障对照表 |
| [`../skills/jumpserver-ops/SKILL.md`](../skills/jumpserver-ops/SKILL.md) | 给 AI agent 的入口 skill（两服务分工、工具速查、铁律） |
| [`../skills/jumpserver-ops/references/version-compat.md`](../skills/jumpserver-ops/references/version-compat.md) | v4 / v5 / 5.3 差异全表（源码级核对 + 真机实测） |
| [`../skills/jumpserver-ops/references/v5-api-traps.md`](../skills/jumpserver-ops/references/v5-api-traps.md) | v5 API 坑表（20 条实测） |
| [`../skills/jms-onboarding/SKILL.md`](../skills/jms-onboarding/SKILL.md) | 资产上线（写操作） |
| [`../skills/jms-access-review/SKILL.md`](../skills/jms-access-review/SKILL.md) | 权限审计（只读） |
| [`JUMPSERVER-API-NOTES.md`](JUMPSERVER-API-NOTES.md) | 上游 API 形状与认证注记 |
| [`llms.txt`](../llms.txt) | 给 LLM 的仓库速览 |
