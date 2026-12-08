# A5710 0603 原厂交互式密码控件回放

原厂 AMITSE 可以为子页所有者执行遮蔽输入。表单中的 `EFI_IFR_PASSWORD` 设置 `EFI_IFR_FLAG_CALLBACK` 后，浏览器根据该项 HII 句柄查找所有者的 `EFI_HII_CONFIG_ACCESS_PROTOCOL`，以 `EFI_IFR_TYPE_STRING` 发送临时字符串编号。空值同样使用非零编号。子页若选用此控件，需要按回调阶段处理，现有同步 `read_masked` 的参数和返回方式与它不同。[UEFI 2.10 的 PASSWORD 握手](https://uefi.org/specs/UEFI/2.10/33_Human_Interface_Infrastructure.html#efi-ifr-password)

## 本板构建输入

`check_password_ui.py` 从原厂 0603 CAP 提取 AMITSE、AMITSESetupData，以及 FFS `1b08a1db-f91a-4fa1-a911-255c417f1cf7` 的 PE。交互式密码表单集为 `01239999-fc0e-4b6e-9e79-d54d5db6cd20`，所有者 PE 的 SHA-256 为 `9e561f96a33a9750ae69c447737cf17dfb520d61a27a9aecc5bf51dcad1b6857`。

原厂目录有八个 type-13 密码项，其中两个同时具备目录标志 `0x21`、IFR 操作码 `0x08` 和题目标志 `0x04`。表单 `0x1F6F` 的 `0x1F5D` 标题为 User Password，表单 `0x1F71` 的 `0x1F68` 标题为 Change User Password。本轮回放使用前者的真实 IFR 和目录行。Setup Security 的 Administrator 和 User（`0x17`、`0x18`）保留原厂的 `0x01` 目录标志与处理方式。

## 运行边界

原厂 AMITSE 选择 type-13 的键盘方法，响应 Enter，创建临时 HII 字符串，按题目 HII 句柄定位驱动并调用 ConfigAccess。一次独立回放执行了原生弹窗的创建、星号设置、Esc 绑定与清理。键盘 Esc 的扫描码为 `0x17`，弹窗返回 `EFI_UNSUPPORTED`，控件正常返回，接收方仅收到空串 CHANGING。回放省略屏幕绘制和硬件按键轮询。

另外 11 个场景在弹窗的输入结果边界提供合成文本、取消及错误框关闭，原厂浏览器自行决定提示顺序、比较两次新值并调用所有者。`check_password_ui.py` 提供只读 ConfigAccess、HII 服务和空缓存，检查调用者使用的协议、题号、字符串类型、阶段及状态。测试接收方只模拟原凭据的存在和校验结果。详细回调记录在 [masked-input.json](masked-input.json)。

| 场景 | 原厂对话框 | 回调观察 |
| --- | --- | --- |
| 首次设置 | 新值、确认 | 空值探测成功，浏览器在两次输入一致后提交新值。探测和新值均有 CHANGING、CHANGED。 |
| 已有 A，改为 B | 当前、新值、确认 | 空值探测返回 `EFI_NOT_READY`，只有 CHANGING。A 验证成功及 B 确认成功时各收到 CHANGING、CHANGED。 |
| 错 A 或在当前密码框取消 | 当前 | 错值被拒后原厂发起错误提示。Esc 只留下初始空探测。 |
| 已验 A，在新值或确认时取消、两次输入不一致 | 当前、新值，或当前、新值、确认 | AMITSE 在收尾时再次发送 A 的 CHANGING、CHANGED。确认不符时还会发起错误提示。 |
| 空凭据时首次设置取消、确认不符 | 新值，或新值、确认 | 收尾时再次发送空值的 CHANGING、CHANGED。 |
| 以 A 为新密码 | 当前、新值、确认 | 所有者收到的值和阶段序列与取消时重送 A 相同。 |
| 所有者明确拒绝 B | 当前、新值、确认 | B 的 CHANGING 返回 `EFI_WRITE_PROTECTED`。浏览器不再发送 B 的 CHANGED。 |

本板适配器须把空探测和已验证旧值的重送作为零写操作。仅凭“校验 A 后的下一次 CHANGING”无法区分确认改密和取消。处理新值时还需重新核实本地已认证管理员，调用凭据服务写入并完整读回 128 字节。此报告只验证原厂控件的交互与协议。独立子页 DXE 的改密、登录身份、Ai Tweaker 入口与断电持久性仍须各自进行功能验收。

## 复现

在已配置本板 `pefile`、`capstone`、`unicorn` 依赖的 Python 环境下，从板线目录运行。报告只含场景标签与公开组件摘要。

```powershell
python -B .\subpage-0603\check_password_ui.py --stock .\baseline\Pro-WS-W890-SAGE-ASUS-0603.ZIP --report .\subpage-0603\masked-input.json
```
