# MiniMax

## MCP 注册

```bash
./bin/jumpserver-mgmt integrations install --client minimax --url https://jumpserver.example.com --write
```

落点：`~/.minimax/mcp.json` 的 `mcpServers.jumpserver`，沿用面板条目形状
（`type` / `enabled` / `configured` / `description` / `command` / `args` / `env`）。
重启 MiniMax Agent 生效。

## 技能

```bash
./bin/jumpserver-mgmt integrations build --binary ./bin/jumpserver-mgmt
mkdir -p ~/.minimax/skills
cp -R integrations/dist/minimax/skills/jumpserver-ops ~/.minimax/skills/
cp -R integrations/dist/minimax/skills/jms-access-review ~/.minimax/skills/
cp -R integrations/dist/minimax/skills/jms-onboarding ~/.minimax/skills/
```

三个技能分别是入口手册、权限核查与资产上线。

⚠️ `~/.minimax/skills/` 是全局共享目录；只想给某个 agent 装时改放
`~/.minimax/agents/<agent>/skills/`。**两处不要各留一份不同版本**——同名技能会随
加载顺序漂移，升级时两处一起换（或只保留一处）。另外 `mcp.json` 里的
`description` 也是 agent 选服务时读到的说明，改工具能力后记得同步。

## 传输

面板以 stdio 为主。远程 HTTP 形态见 [`../common/http.json`](../common/http.json)；
MiniMax 是否接受 `type: http` 未真机确认。

## 验证

```bash
python3 integrations/verify.py --stdio-only
```

## 回滚

- 恢复 `~/.minimax/mcp.json.bak-*`，或删 `mcpServers.jumpserver`
- 删 `~/.minimax/skills/` 下对应的三个目录