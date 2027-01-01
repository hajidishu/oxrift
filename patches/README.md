# 定制补丁

本目录保存相对上游 `main` 分支的定制改动补丁，便于审计、迁移与在上游同步冲突时对照。

- `xboard-node.patch`：从上游基提交到 `custom/xboard-node` 分支的完整 unified diff（由 `git diff main...HEAD -- . ':(exclude)patches/xboard-node.patch'` 生成）。
- 定制改动在分支上以清晰提交隔离；主要文件清单见 `docs/xboard-node.md` 第 5.1 节。
- 补丁不包含任何密钥、真实地址、临时产物或构建产物。
- 上游同步（`scripts/sync-upstream.sh`）按提交合并上游稳定版并校验定制标记；冲突时中止并提示人工处理。冲突解决后应重新生成本补丁。
