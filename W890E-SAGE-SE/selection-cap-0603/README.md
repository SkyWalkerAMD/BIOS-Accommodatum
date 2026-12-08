# A5709 0603 原生 Security 改密整包离线审查

**已构建完整 CAP。此版本会拒绝改密，包括真实管理员在板上选择该项的情况。** 找回的工程提供了 Security 发布、选中控件、密码对话框和 Ai Tweaker 入口，但缺少能从当前 ASUS 登录取得已认证管理员及登录实例的实现。整包中的身份提供者明确返回未知。板载 USB BIOS FlashBack 的受理和实板冷启动均未测试。[完整离线审查件](offline-review/A5709-0603-SECURITY-OFFLINE-REVIEW.CAP?raw=true) · [逐项验证](offline-review/validation.json)

## 三次构建

以 `521a962e1aad689e70c2958fc2ab2ae28ccc16a3` 的板线为基线。从历史归档中校验 26 个编译输入，调用本板 `integration05` 目标和 `packaging05` 封装器。第三次构建在选中项补丁之上加入管理员复核。两个独立目录均从源码重新编译、封装并从磁盘上的最终 CAP 提取 AMITSE，与各自的编译合成产物逐字节比较。

| 构建内容 | 完整 CAP 的 SHA-256 | AMITSE 的 SHA-256 |
| --- | --- | --- |
| 历史源码原样重建 | `ff285c0d10fe75f5909f924c06e7062a9c3356814956fc764f631aa7c54b6c02` | `81e5e3d2b340a67a28ce053b4a480eacc8c4840ff350cd4ec9d243829566b5e5` |
| 仅加入 `observer-selection.patch` 的对照 | `57755556e07808a34c4a13cf4aaec9d0634d0c16b77bbb0cfd62a4e624969155` | `1df9afd0c3d6056859e509f9f98387ac55ddc2d04ca6301fcedcb84a64ac37ae` |
| **最终离线审查件** | `8f66efba03fc601e97742a736f5520dec6853e1220645603fce5602f94b92e02` | `2ba013f1cd5d14d570f8a76c559ef6ab832ba992def5bd8ca250726a74320a37` |

最终 CAP 为 **67,112,960 字节**，内置 `$FID` 为 A5709 / 0603。配套 AMITSE 为 1,074,688 字节。Setup 与原厂逐字节一致，另有 472 个内卷 FFS 和 7 个外卷 FFS 保持一致。DXE 外卷以外的整包字节与公开原厂件一致。构建使用原厂 CAP 和与历史记录匹配的源码。测试凭据和 OVMF 变量盘只在测试进程及临时目录内使用。[配套 AMITSE](offline-review/AMITSE.A5709-0603-SECURITY-OFFLINE-REVIEW.pe?raw=true)

## 原生菜单、角色与凭据

| 最终 CAP 的回读对象 | 实际结果 |
| --- | --- |
| 启动和菜单发布 | AMITSE 解析前调用 `i05_services`，绑定原生 Setup 的 ConfigAccess、`mp_callback` 和 `mp_native_publish`。在原厂 Forms 上执行从 CAP 提取的 `w890_security_insert`，Security `0x271D` 中的 `0xFFD0` 由 0 个变为 1 个。历史清除与校验控件 `0xFFD1 / 0xFFD2` 也各出现一次。此构建沿用历史控件和回调。 |
| 改密和入口 | Security 走 `mp_callback → mp_call_provider → w890_config_callback`。历史 `0xFFD0` 在未设置独立密码时可进入登记分支，已有 A 时进入改密分支。Ai Tweaker `0x2713` 的 `n05_check` 经已解析的 provider 函数指针发起验证。改密与入口使用同一变量 `AiTweakerPasswordW890V1`，GUID 为 `7aa1505b-ef11-4c41-9002-427f826903e6`。实际 Get/Set 的变量名和 GUID 参数已核对。属性为 `NV | BS`，长度为 128 字节。 |
| 本次新增的复核 | 打开可写动作时核实 ConfigAccess、HII、Security 表单、所选问题、管理员身份、登录实例和发布代次。保持动作有效期间复查，读取旧记录后、调用 SetVariable 前再次复查。审查件从 CAP 取出的函数在身份未知时拒绝 `0xFFD0 / 0xFFD1`。原厂 Administrator/User 两个口令槽、比较函数和随后生成角色通知的代码已与原厂逐字节核对。 |

原厂 AMITSE 比较结果区分 User 和 Administrator 槽。随后生成的有效权限可能把 User 映射为 2。结果通知和 SetupEnter 都发布空接口，SystemAccess 是显示值。原厂 Redfish 的 User Manager 调用和 DxeFrb 的密码提示通知也未提供 AMITSE 当前登录实例。已检查本板归档 641 个源文件及已识别的板线接口，未定位到可消费的已认证登录生命周期。机器码回读与归档检索范围见验证记录。[原厂认证及会话证据](../owner-0603/README.md) · [本次整包读回](offline-review/validation.json)

继续原生接入**只缺一份与 A5709 0603 匹配的 Setup/AMITSE 登录所有者回调源码或调用样例**。它需在同一次观察中将实际命中的 Administrator 槽绑定到仍有效的登录实例，注销或切换用户时撤销，并在同一管理员重新登录时返回新的实例。当前页和所选控件已有历史读回路径。取得该登录来源即可实现 `W890_SETUP_OWNER.visit`，并替换本工程的 `w890_0603_platform_owner` 离线实现。[接口声明](../native-change-0603/change.h) · [本轮角色复核](admin_visit.c) · [离线提供者](offline_owner.c)

## 本轮执行的验证

| 环境 | 结果 |
| --- | --- |
| 最终 CAP | 重新解包、核对内部板号、版本和驱动。执行回读 AMITSE 的菜单生成、Ai Tweaker 页面分类及身份未知的拒绝分支。HII 字符串编号由测试提供。 |
| 回调宿主，14 个场景 | 使用固件链接中的 9 个目标文件、原管理动作及持久化源函数。测试程序提供登录、浏览器选择、键盘和变量服务。模拟 Administrator 的 A/B/B 只出现一次对话、只写一次。读回并比对全部 128 字节后才出现 `Done.`，后续 CHANGED 回调不再写。新记录校验 B 成功、A 失败。 |
| 失效和错误 | 在确认 B 时注销、换 User、同一管理员重新登录、改选控件或刷新，或在写前读旧值时改选，均零次写入，A 的 128 字节保持一致。User 和未知身份打开零次对话。错 A、两次 B 不一致或 Esc 同样保留 A。变量服务明确拒写时有一次写入尝试，读回 A 不变。模拟写成但最后一个回读字节错误时，抑制成功提示。 |
| 既有板线回归 | 重新执行了 131 项宿主检查、两次 OVMF 启动的 25 项检查，以及 22 项角色检查、三次 OVMF 启动的 78 项检查。三次启动使用同一变量盘，依次登记、改密和再次启动。改密后重进及重启均拒 A、接受 B。这些 OVMF 程序的身份和导航由测试提供。[本次复跑结果](baseline-regression.json) |
| 实板 | 整个 ASUS BIOS 退出重进、断电冷启动、原厂口令登录及 USB BIOS FlashBack 受理待板上验证。 |

## 构建与恢复

在保留本地板线和已找回归档的工程根目录运行下列命令。

```powershell
.\local\tracks\W890E-SAGE-SE\selection-cap-0603\build.ps1
```

独立公开检出使用 `W890E-SAGE-SE\selection-cap-0603\build.ps1 -InputsRoot <本地工程根目录>`。输入为本板原厂恢复 CAP、`local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip`、Zig 0.14.1、与历史记录匹配的 liblzma、Python 3.11+（Capstone、Unicorn）。可用 `-Zig`、`-Encoder`、`-PythonPackages` 指定工具位置。临时目录位于输入工程的 `.tmp-codex` 下。脚本在全部检查通过后写入同目录的 `offline-review`。

既有宿主和 OVMF 回归可分别用板线中的 `native-change-0603\reproduce.ps1` 和 `owner-0603\check.ps1` 复跑。两份脚本均支持显式指定 `--stock`、`--zig`、`--qemu` 和 `--ovmf-dir`。[既有改密验证](../native-change-0603/README.md) · [登记到冷启动的三次启动验证](../owner-0603/README.md)

本地原厂恢复件为 `local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP`，SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。原厂载荷签名与固件公钥证书校验均通过。本次修改的 DXE 卷属于签名覆盖范围。离线审查件的原厂载荷签名校验失败，固件公钥证书校验通过。FlashBack 候选状态留待真实管理员接入后重新评估。[签名校验实现](../capsule-0603/verify_stock.py) · [文件摘要](SHA256SUMS.txt)
