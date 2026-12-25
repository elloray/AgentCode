# L1 受管工作区演示

先按[操作手册](../../docs/l1-managed.zh-CN.md)登记本机工具，保存操作者独立持有的安装目录和摘要。以下脚本只导入随附的合成文件和项目策略。每次创建新的私有目录，不需要账号、外部模型服务或 Git 远端。

```sh
bash examples/l1-managed/demo.sh vim "$install_dir" "$install_pin"
```

第一个参数可以替换为以下模式。每次演示都会生成验证记录，只有通过测试且封存后才导出新目录。

| 模式 | 需要的客户端 | 结果 |
| --- | --- | --- |
| `vim` | 系统 Vim 和 Apple clangd | 诊断从一个错误变成零个，保存 `src/sample.c`，通过两个用例 |
| `vim-move` | 系统 Vim | 先拒绝目标版本不符的改名，再按读取的版本把文件移到 `archive/notes.txt` |
| `codex` | Codex App Server 和共享本地模型 | 自主读写 `src/add.py`，修正加法并运行三个用例 |
| `codex-move` | 同上，开启 `--file-operations` | 分别读取源和空目标，再提交一次跨目录改名。记录应有 5 个成功请求、6 个底层帧 |
| `handoff` | Codex、本地模型和 Vim | Codex 读文件后交接，Vim 的第一次盲写必须拒绝，重新读取后修复、测试和封存 |
| `sublime` | 独立的 Sublime Text 图形实例和 Apple clangd | 手工将 `return nope;` 改成 `return 0;`。在 AgentCode L1 菜单内保存、测试、封存并退出 |

`sublime_exercise.py` 只用于自动验收。人工打开的受管实例不加载该脚本。若已有正常的 Sublime 实例，启动器会拒绝接管。

每次启动都会打印记录目录。`init.json` 是初始可信头，`*.heads` 保存对应连接的成功检查点，`audit.json` 记录最终状态，`export/` 是导出结果。模型可能选错步骤或提前结束。未封存、超时或被拒时，保留原检查点和记录，按手册核对状态。不要在未确认上一笔结果时重复提交。

[完整验收脚本](../../scripts/l1_managed_verify.sh)还检查部分批次、断线恢复、本地 Git 条件更新及独立的证明重放。VS Code 只包含[适配器契约验证](../../sdk/vscode-managed/README.md)。

[仓库实测入口](../../docs/l1-managed.zh-CN.md#用这个仓库的文件检查交接)另外使用仓库中已固定摘要的 Python 和 TypeScript 文件。`configuration.vim` 和 `repository.vim` 只用于这些临时副本。它们不会修改当前仓库。
