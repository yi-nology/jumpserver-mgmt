# 接入 Octop（腾讯开源的自托管 AI 助手）

> Octop 是腾讯开源的**自托管多用户 AI 助手**（[TencentCloud/Octop](https://github.com/TencentCloud/Octop)）。
> 本文只讲**管理面**（`jumpserver-mgmt`）；执行面见
> [jumpserver-exec 的对应文档](https://github.com/yi-nology/jumpserver-exec/blob/main/docs/OCTOP.md)
> —— 连接器字段、stdio 环境变量、工具名前缀这些机制两边完全一样，本文只列差异。

## 0. 接入点是连接器，不是插件市场

Octop 的三个扩展入口：

| 入口 | 实际是什么 | 对本服务 |
|---|---|---|
| **连接器 → 自定义 MCP** | Octop 原生 MCP 客户端（`stdio` / `streamable_http`） | ✅ **就是这里** |
| 插件市场（/plugins） | Python 进程内插件（`kind` 只有 tool/skill/hook/channel） | ❌ 不是 MCP 宿主；本仓提供 `kind: skill` 的操作手册插件 |
| 专家市场（/experts） | 人格包（`manifest.json` + `SOUL.md`/`IDENTITY.md` + `skills/`） | ⚠️ 人格与技能层；**连接器不随包走**，安装者自己选 |

本仓额外提供一份**「堡垒机运维专家」专家包**（见第 4 节）：把管理面与执行面的
技能、人格、快捷提问打成一个 zip，可放进私有专家市场。

## 1. 前置

- `jumpserver-mgmt` 已安装/构建好，`--doctor` 自检通过。
- 堡垒机凭据可用：`JUMPSERVER_URL` + `JUMPSERVER_TOKEN`（或用户名/密码/OTP）。
  ⚠️ 管理面的 token 往往就是**管理员权限面**（取决于它绑定的账号：能建资产、改权限、
  删用户）。给 Octop 用之前先建一个权限够用就行的专用 token；下面的模板默认
  `JMS_READ_ONLY=1`（只读），确认读工具都能用再改成 `0`。
- Octop 能在这台机器上跑 `octop run`（stdio 连接器由 Octop 拉起本机程序）。

## 2. 连接器配置

### 2.1 stdio（单机）

粘到 **Octop → 连接器 → 自定义连接器 → JSON**：

```json
{
  "jumpserver": {
    "display_name": "JumpServer 管理面",
    "transport": "stdio",
    "command": "/absolute/path/to/jumpserver-mgmt",
    "args": [],
    "env": {
      "JUMPSERVER_URL": "https://jumpserver.example.com",
      "JUMPSERVER_TOKEN": "replace-me",
      "JMS_READ_ONLY": "1"
    },
    "default_open": true
  }
}
```

同款文件：`integrations/octop/connectors.stdio.json`。
⚠️ 模板默认 **`JMS_READ_ONLY=1`**（只读）：先确认读工具都能用，再改成 `0` 放开写。
⚠️ `env` 必须显式写全（Octop 的 stdio 连接器不继承完整宿主环境）；`command` 用
绝对路径。每次工具调用都是新进程，进程内的连接与缓存不跨调用保留。

### 2.2 streamable_http（多用户/远程）

⚠️ **共享 HTTP 连接器 = 所有 Octop 用户共用服务进程那枚堡垒机凭据。**
`JMS_HTTP_TOKEN` 只保护「Octop → 服务」这一跳；真正决定能改什么的是进程里的
`JUMPSERVER_TOKEN`。管理面 token 权限大（建/改/删资产、权限、用户），所以多用户
场景优先**每人 stdio** 或**每人独立服务**；要共享就必须接受「堡垒机侧只有一个身份」，
并把 token 收到最小权限。

```bash
export JMS_HTTP_ADDR=127.0.0.1:8731
export JMS_HTTP_TOKEN="$(openssl rand -hex 32)"
export JUMPSERVER_URL=... JUMPSERVER_TOKEN=...
jumpserver-mgmt serve http
```

```json
{
  "jumpserver": {
    "display_name": "JumpServer 管理面",
    "transport": "streamable_http",
    "url": "http://127.0.0.1:8731/mcp",
    "headers": {
      "Authorization": "Bearer YOUR_TOKEN"
    },
    "default_open": true
  }
}
```

同款文件：`integrations/octop/connectors.http.json`。
⚠️ `JMS_HTTP_TOKEN` 就是整个访问策略；默认只绑 `127.0.0.1`，跨机访问要自己加
TLS/反向代理与 ACL。

⚠️ **探测能列出 100 个工具，不代表 token 对**：`tools/list` 不碰堡垒机。验证凭据要
调一次 `jms_status`（它会打 `/users/profile/`，看 `auth_ok` / `error`）。

## 3. 工具名与工具规模

Octop 给工具名加前缀：`{连接器名}_{工具名}`。本仓 server 名建议 `jumpserver`
⇒ 实际工具名是 `jumpserver_jms_assets_list`、`jumpserver_jms_permission_coverage` …
技能与文档里用裸名指代，模型按实际带前缀的名字调用。

管理面 **100 个工具**，执行面 19 个（无 REST 凭据 18）。两个都挂给同一个专家 =
116 个工具，部分模型会静默截断长工具列表 ⇒ **按任务分开挂**：改配置挂管理面，
跑命令挂执行面；要一起用就建两个专家。Octop 的自定义 MCP **不支持工具白名单**
（归一化只保留 transport/url/headers/command/args/env 等字段，`allowed_tools` 会被
丢掉），只能整台服务器启停。

## 4. 专家包（/experts）

`integrations/octop/expert/` 是「堡垒机运维专家」的人格包源码：

- `manifest.json`：id/版本/场景/双语名称与简介/快捷提问/定时任务示例；
- `SOUL.md`、`IDENTITY.md`、`USER.md`：人格、职责边界、用户画像；
- 构建时把本仓 `skills/`（`jumpserver-ops`、`jms-access-review`、`jms-onboarding`）
  和执行面的 `skills/jms-exec-ops` 一起放进 `skills/`。

```bash
# 执行面 skill 默认从同级的 ../jumpserver-exec/skills 取；也可以用参数指定
./bin/jumpserver-mgmt integrations octop --exec-skills /path/to/jumpserver-exec/skills
```

产物在 `./bin/octop-market/`：

```text
octop/market/experts/jumpserver-ops/1.0.0/jumpserver-ops-1.0.0.zip
api/market/experts              # 专家市场目录响应（无扩展名）
octop/market/plugins/jumpserver-ops/1.0.0/jumpserver-ops-1.0.0.zip
api/market/plugins              # 插件市场目录响应（无扩展名）
stage/plugin-jumpserver-ops/    # CLI 安装用的插件目录
```

私有市场：把 `octop/` 与 `api/` 挂到一个静态站（或 nginx），然后：

```bash
export OCTOP_PORTAL_ORIGIN=http://market.internal:9000
export OCTOP_MARKET_REMOTE_ORIGIN=http://market.internal:9000

# 执行面 skill 默认从同级的 ../jumpserver-exec/skills 取；也可以用参数指定
./bin/jumpserver-mgmt integrations octop \
  --download-origin "$OCTOP_MARKET_REMOTE_ORIGIN" \
  --exec-skills /path/to/jumpserver-exec/skills
```

`OCTOP_PORTAL_ORIGIN` 只写协议+主机+端口，不带路径；`download_url` 的主机必须与
`OCTOP_MARKET_REMOTE_ORIGIN` 一致 —— 所以构建**必须**传 `--download-origin`
（默认 `127.0.0.1:9000` 只适合本机测试）。两个仓 `--out` 到同一个市场根目录时，
`api/market/plugins` 会按 id 合并，不会互相覆盖。
改完等约 30 秒缓存或重启 Octop；然后在「专家 → 发现专家」里就能看到并安装。
⚠️ 专家包**不能**预置连接器：安装者装完专家后，仍要按第 2 节自己加连接器。

## 5. skill 插件（/plugins）

`integrations/octop/plugin/` 是 `kind: skill` 的 Octop 插件：不注册工具，只把本仓
三个技能同步进 agent 工作区。

```bash
./bin/jumpserver-mgmt integrations octop
# CLI 收「目录」，不收本地 zip 路径：
octop plugin install ./bin/octop-market/stage/plugin-jumpserver-ops
octop plugin reload
```

控制台也可以装 ZIP：**插件管理 → 从本地 ZIP 安装** →
`./bin/octop-market/octop/market/plugins/jumpserver-ops/1.0.0/jumpserver-ops-1.0.0.zip`。

⚠️ 插件只带「操作手册」，不提供工具；仍需先配连接器。

## 6. 安全与运维要点

- **写操作要 `confirm=true`**：门禁在工具内部（`jms_*_create/update/delete` 等），
  Octop 的审批是另一层，两层不冲突。
- **只读模式**：`JMS_READ_ONLY=1` 拒掉一切非读工具；管理面先只读跑通，再按需放开。
- **权限面**：管理面 token 能改堡垒机自己的配置；别把管理员 token 交给一个会
  被网页/IM 消息驱动的 agent。用专用账号 + 最小权限。
- **审计**：管理面的 `jms_operate_logs` / `jms_password_change_logs` 能回查改动；
  执行面的 `jmsx_audit_query` 查的是本机门禁留痕（两边不是同一份）。
- **长任务**：管理面的 `jms_job_run` **默认就是异步** —— `wait=0` 立即返回
  `task_id`，用 `jms_job_status` 轮询（`jms_job_list` / `jms_job_stop` 配套）；
  `wait=N` 最多阻塞 300 秒。要「机器上脱离进程、重启后还在」的作业，用执行面
  `jmsx_bg_*`。

## 7. 验证

```bash
python3 -m venv /tmp/octop-venv
/tmp/octop-venv/bin/pip install 'mcp>=2.0,<3'
/tmp/octop-venv/bin/python integrations/octop/verify.py
```

脚本用 Octop 同款 Python MCP SDK：stdio 起进程、`initialize` + `tools/list`；
HTTP 起 `serve http`、带 Bearer 连 `/mcp`。没配 `JUMPSERVER_*` 时用 `.invalid`
占位把服务拉起来，`jms_status` 会报连不上堡垒机 —— 但 MCP 往返已经证明。

## 8. 故障对照

| 现象 | 原因 | 修法 |
|---|---|---|
| 探测失败 / 工具为空 | 二进制路径不对、进程启动即退出（**探测成功不代表 token 对**：`tools/list` 不碰堡垒机） | 先在终端手动跑一次看 stderr；再用 `jms_status` 看 `auth_ok` / `error` 验凭据 |
| HTTP 401 | Bearer 与 `JMS_HTTP_TOKEN` 不一致 | 重抄 token；注意 Bearer 前缀与空格 |
| 工具名对不上 | Octop 加了 `{server}_` 前缀 | 用 `jumpserver_jms_*`；或改连接器名 |
| 专家装了但没有工具 | 专家包不带连接器 | 按第 2 节加连接器，再在对话里勾选 |
| 插件装了但技能没出现 | 没 `octop plugin reload` / 没重启 agent | reload 后新开对话；看 `octop plugin list` |

## 9. 公开市场上架

本文交付可安装的包与私有市场素材。上架 octop.cloud 公共市场是另一套审核/提交
流程，不在本仓范围内。
