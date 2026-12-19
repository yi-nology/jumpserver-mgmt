# Qoder

## 配置

```bash
./bin/jumpserver-mgmt integrations install --client qoder --url https://jumpserver.example.com --write
```

落点：`~/.qoder/settings.json` 的 `mcpServers.jumpserver`。国内版：

```bash
./bin/jumpserver-mgmt integrations install --client qoder --config ~/.qoder-cn/settings.json \
  --url https://jumpserver.example.com --write
```

写入后在 Qoder 会话里执行 `/mcp reload`（或重启）。

## 条目形状

`mcpServers.<name>`；`type` 不写默认 stdio，显式写更稳。HTTP 用 `type: http` + `headers`。
Qoder 还支持 `trust`、`includeTools` / `excludeTools`，以及用户级 / 项目级 / 本地级作用域。

## 验证

```bash
python3 integrations/verify.py --stdio-only
```

⚠️ 本机未装 Qoder，**未真机验证**。

## 回滚

恢复 `settings.json.bak-*`，或删 `mcpServers.jumpserver`。

⚠️ 管理面是管理员权限面；只读诉求用 `--env JMS_READ_ONLY=1`。