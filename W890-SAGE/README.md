# Pro WS W890-SAGE 0603 原厂基线

本目录提供 Ai Tweaker 独立密码开发用的只读校验器。当前进度是原厂板型和菜单定位，独立密码功能仍在开发前期。

从 ASUS 下载 Pro WS W890-SAGE 原厂 0603 ZIP，使用 Python 3.11 或更新版本在本目录运行下列命令。也可传入该 ZIP 中的原厂 CAP 路径。[ASUS BIOS 支持页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE)

```powershell
python -B verify_baseline.py .\Pro-WS-W890-SAGE-ASUS-0603.ZIP
```

程序先核对输入摘要，再从 Setup 中读取英文标题、表单和跳转。对本板 0603 已核实 Security 为 `0x271D`、Ai Tweaker 为 `0x2713`。W890E-SAGE SE 的 0603 已作为错板样本验证，校验器会拒绝该输入。[基线清单](baseline.json)
