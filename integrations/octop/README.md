# Octop 集成素材

接 Octop 的**入口是「连接器 → 自定义 MCP」**，不是插件市场；插件与专家只是
让 agent 更会用这些工具。完整说明见 [`../../docs/OCTOP.md`](../../docs/OCTOP.md)。

| 文件 / 目录 | 用途 |
|---|---|
| `connectors.stdio.json` | 单机模式：Octop 拉起 `jumpserver-mgmt`，粘进自定义连接器 |
| `connectors.http.json` | 多用户/远程：连 `serve http` 的 `/mcp`（Bearer） |
| `plugin/` | `kind: skill` 插件源码（管理面三个技能，不注册工具） |
| `expert/` | 「堡垒机运维专家」人格包源码（manifest + SOUL/IDENTITY/USER） |
| `integrations build` | 组装插件 zip、专家 zip、私有市场目录 JSON |
| `verify.py` | 用 Octop 同款 Python MCP SDK 验 stdio 与 HTTP 互操作 |