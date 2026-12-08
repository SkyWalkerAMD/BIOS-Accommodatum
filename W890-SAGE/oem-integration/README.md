# Pro WS W890-SAGE 0603 原生 Setup 集成审查件

**实板可刷 CAP 仍待 OEM 接入和签署。** 板型为 ASUS Pro WS W890-SAGE（非 E、非 SE），A5710 0603。本轮从 `ffb7c11` 的原生库继续验证改密。已有 A 时，确认 B 后变量立即写回。原厂 Setup 已定位到实际回调，仍需绑定 `0x70F2` 和已认证管理员。[原厂调用回放、失败保留 A 的实测及最小材料](password-change.md)

| 交付物 | 用途 | 字节 | SHA-256 |
|---|---|---:|---|
| [W890-SAGE-0603-AiTweaker-OEM.lib](W890-SAGE-0603-AiTweaker-OEM.lib) | 原厂 Setup 工程链接、审查与回归 | 24,210 | `9ebb29366ffc863ffb90332206f9222469d3555cc905bdfe8c157fa410f87204` |
| [Security.vfrinc](Security.vfrinc) 和 [Strings.uni](Strings.uni) | 合并到本板 Security 表单与 HII 字符串包 | 见清单 | [文件摘要](SHA256SUMS.txt) |
| [W890-SAGE-0603-Security-review.hii](W890-SAGE-0603-Security-review.hii) | OEM 审查用独立表单集，含原厂使用的英文与简体中文语言标签 | 1,292 | `3743623ea7cd4c9b7e5672af397451547d6dacdcb06b5eff1851187bdf32d1d6` |

## 原厂更新入口

| 检查 | 本次结果 |
|---|---|
| 板型与 0603 恢复包 | 原厂 ZIP 为 19,883,441 字节，SHA-256 为 `4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346`。内含 CAP 为 67,112,960 字节，SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。核对了 CAP 内的板型文本、`$FID` 项目标识 `A5710` 和版本字段 `06/03`。 |
| USB BIOS FlashBack 文件名 | 用同一 ZIP 中的 BIOSRenamer 在空目录处理原厂 CAP，实际输出 `A5710.CAP`，逐字节回读与输入一致。华硕指明该名称、专用 USB 端口和对应型号固件。 |
| CAP 内容签名 | 4 KiB 的 AMI 签名封装内有 64 MiB SPI 数据。核对 32 个 ROM 区段、固件内公钥文件与签发公钥，独立验证两级 RSA-2048 PSS / SHA-256 签名。Setup、AMITSE 及菜单数据所在的外层卷完整受固件签名覆盖。将压缩输入的一个比特只在内存中的负例摘要里改变，原签名校验失败。 |
| 异板控制 | W890E-SAGE SE 0603 的 CAP 与本板等长，两级签名也能用相同公钥验证。`$FID` 项目标识为 `A5709`。本板校验器接受原厂 ZIP、原厂 CAP，对该 SE CAP 返回 1。 |
| EZ Flash 与板载 FlashBack | 华硕列出两种入口。原厂 0603 的更新组件内同时找到文件不适用、安全验证失败两类消息。华硕 EZ Flash 说明允许选用相应机型 CAP，并说明 Intel ME 版本兼容条件。现有资料没有给出本板 FlashBack 控制器的完整内容校验规则、测试证书接受策略或可执行的板外预检器。本轮没有运行任一板载更新器；两级签名结果只适用于上列原厂文件。 |

原厂恢复包在本地 `local/tracks/W890-SAGE/baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP`。下载页公布的是 ZIP 摘要。实测的 FlashBack 命名、固件签名覆盖范围、两层固件卷校验和、原厂 Setup PE、IFR、英文字符串包、AMITSE 及页面数据摘要均可回读。[原厂包验签与组件回读](results/stock.json) · [华硕 0603 下载页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [FlashBack 说明](https://www.asus.com/global/support/faq/1038568/) · [EZ Flash 对 CAP 的说明](https://servers.asus.com/support/faq/detail/1054166)

## 原生组件与接入点

1. 静态库包含原有的密码状态机、密码算法、本板变量适配器、表单门控，以及新的 OEM 回调。构建脚本从本板原厂 IFR 生成 27 个受保护表单的目录，固定并检查所有 COFF 时间戳为零。两个构建目录和独立发布检出隔时重建均得到相同的库。重新打开最终库取出全部五个 x64 COFF 成员，分别与编译器输出比对。[构建和成员摘要](results/build.json)
2. 在原厂 Security `0x271D` 中合并两个 ACTION 和字符串，重新生成该板的 HII 与 AMITSE 页面目录。新增问题 `0x70F2`、`0x70F3` 在原厂表单包中均未占用。用独立测试表单集编译片段并回读，确认两个问题、提示文本索引、回调标志及空 VarStore。最终字符串索引由 OEM 工程分配。原厂 Administrator/User 问题为 `0x17/0x18`。[VFR 源码](Security.vfrinc) · [原厂控件归属](../native/README.md)
3. 浏览器初始化时向 `w890_init` 提供真实 Setup HII 句柄、当前管理员身份查询、原生遮蔽输入对话框、UEFI 变量服务、EFI RNG 和单调时钟。管理回调只在两个新增动作的 `EFI_BROWSER_ACTION_CHANGING` 阶段执行。第一次登记和每次改密均确认新密码，改密及清除校验当前密码，对话框返回后重新检查管理权限。独立凭据立即写 NV 并回读。[原生接口](policy.h) · [凭据格式与失败语义](../password/README.md)
4. OEM 调度者须在展示目标内容前解析真实 HII 所有者、表单集与目标 Form ID，调用 `w890_enter_page`。普通 REF、左右页签、收藏、历史和直接请求子页均需接入。拒绝时保留可访问页面，退出受保护子树使访问授权失效。原厂根页 Q3 和左右页签经过不同的 AMITSE 分派，已核对的逐题 FORM_OPEN 回调没有提供统一的进页否决点。[本板静态证据](../native/evidence.json) · [UEFI 浏览器回调语义](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html)
5. 将每个受保护待保存项的原始页面、问题号和规范化值交给 `w890_prepare_edit`。在原厂提交进行第一次持久写入前，对待保存项目逐项调用 `w890_can_submit`。离开页面后，已授权编辑的原值仍可提交；替换的值、过期凭据和已结束的浏览器会话均被拒绝。放弃修改时由原厂浏览器丢弃对应编辑记录，完全退出调用 `w890_end_browser`。F10 确认、保存以及 Esc 由原生浏览器执行。[实现](policy.c)

加载库的 OEM 工程可使用 `oem-integration/`、`oem-integration/include/`、`password/`、`ui/` 作为包含目录。当前交付的板型头文件由同一原厂 CAP 生成。[板型头文件](include/sage_profile.h)

## 回归与实板边界

| 运行环境 | 已验证 | 实板待确认 |
|---|---|---|
| 本次库链接到测试用固件入口 | 三个独立 OVMF 进程，40 项通过。运行的是从交付库链接出来的代码，使用实际 UEFI GetVariable、SetVariable 和 RNG。覆盖已有 A 时的角色、错密、确认不一致、取消、变量拒写及成功改密，也复验了 27 页、离开重锁、冷启动和清除。宿主独立读取第二代启用记录和第三代清除记录。[结果](results/owner.json) | 此测试由夹具提供角色、目标页和密码对话框。实板需验证 ASUS 提供的对应服务和各条真实分派路径。 |
| 既有两份 VM EFI | 空白 OVMF VARS 起步，七次冷启动，37 组全部通过。已检查写入失败保留旧密码、真实 F10 扫描码、Esc 丢弃和最终 pflash。正确板 ZIP/CAP 与 SE 拒绝三例均重跑。[结果](results/vm01.json) | 原厂 Administrator/User 登录、原生 F10 完整保存、Esc 和断电持久化。 |
| 工厂镜像与板级构建材料 | 重跑八个输入目录及递归归档盘点。35,931 个普通文件、33,408 个归档成员，未发现板级 DSC/FDF、AMI SDL、VFR 等描述文件。结构化结果与基线记录一致。已有 Q35 SEC 停点及 OVMF PCD 停点沿用原记录。[材料盘点](../platform-inputs/archive-inventory.json) · [既有原厂启动记录](../platform-inputs/README.md) | 完整修改 CAP 的构建、更新器接收和上电。当前只有原厂卷和独立审查库可分别回读。 |

## 继续完成 CAP 所需的最小材料

- **集成**。提供本板 0603 可重建 Setup、AMITSE 菜单和对应固件卷的 OEM 工程子集，或华硕支持的同等扩展接口与可运行示例。需要覆盖实际角色、渲染前选页与提交前检查，并附板级封装配方。已有原厂 ZIP、两份 VM EFI 和密码核心。
- **更新授权**。厂商提供能为这块板及指定入口签署最终镜像的服务，或提供板上明确受信的工程签署流程和对应验收工具。密钥可始终由厂商保管。厂商若代集成，可直接返回已签 CAP、所用入口和能将编译产物对应到实际 PE/HII 的构建清单。届时以收到的最终 CAP 为准，重新验证板型、签名、实际卷、组件和菜单。实板由板主验收。

## 复现

以下 PowerShell 命令从本地工程根目录执行。Python 3.12、Zig 0.14.1、TianoCore VfrCompile 2.01 用于构建，验签脚本使用 Python `cryptography`（本次为 50.0.2）。本机 Zig 和 QEMU 复用项目缓存，原始工具归档在 `local/BIOS-build-inputs/tools/`；可将变量指向另外解包的同版本工具。VFR 编译器的固定文件 SHA-256 为 `3f3d7f2f1ce9867a0cb964abbfcd979babac792aa4da7d57295136b6780cf8a7`。[TianoCore 固定版本](https://raw.githubusercontent.com/tianocore/edk2-BaseTools-win32/dc6be144884230c92390f529efdacf36aabbb8a5/VfrCompile.exe)

```powershell
$py = "$env:USERPROFILE/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe"
$board = 'local/tracks/W890-SAGE'
$src = "$board/oem-integration"
$stock = "$board/baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP"
$se = '../BIOS-Parametrorum-Praedefinitorum/bios_raw/asus-pro-ws-w890e-sage-se/Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP'
$work = '.tmp-codex/W890-SAGE/reproduce-oem'
$zig = '.tmp-codex/W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe'
$vfr = '.tmp-codex/W890-SAGE/tools/VfrCompile.exe'
$qemu = '.tmp-codex/W790E-SAGE-SE/tools/qemu'
New-Item -ItemType Directory -Force "$work/tmp" | Out-Null
$env:TEMP = $env:TMP = $env:TMPDIR = (Resolve-Path "$work/tmp").Path
$env:UV_CACHE_DIR = "$work/uv-cache"
$env:PIP_CACHE_DIR = "$work/pip-cache"
& $py -B "$src/check_stock.py" --stock $stock --se-cap $se --work "$work/stock" --report "$work/stock.json"
& $py -B "$src/build_oem.py" --stock $stock --zig $zig --vfr $vfr --work "$work/a"
& $py -B "$src/build_oem.py" --stock $stock --zig $zig --vfr $vfr --work "$work/b"
$name = 'W890-SAGE-0603-AiTweaker-OEM.lib'
Get-FileHash "$src/$name", "$work/a/$name", "$work/b/$name" -Algorithm SHA256
& $py -B "$src/check_owner.py" --stock $stock --zig $zig --library "$src/$name" --work "$work/owner" --qemu "$qemu/qemu-system-x86_64.exe" --code "$qemu/share/edk2-x86_64-code.fd" --vars-template "$qemu/share/edk2-i386-vars.fd"
```

仅持有公开检出时，将 `$board` 设为 `W890-SAGE`，并将原厂输入及工具变量指向其离线副本。既有 37 组测试和异板拒绝测试的命令见[原回归入口](../native-startup/qa/README.md)。

## 获得合格 CAP 后的实板验收顺序

1. 按厂商指定入口确认本板标识、镜像 SHA-256 和版本，完成更新后冷启动，验证原厂 Administrator/User 登录。
2. 在 Security 检查普通 User 无法登记。管理员登记独立密码，确认两次输入一致。
3. 分别从普通入口、左右页签及收藏或直接子页进入 Ai Tweaker。每次独立尝试先输入错误密码确认内容不可见，再用正确密码进入。
4. 从子页退到公开页面，重新进入应再次询问。改动一项可恢复设置，执行 Esc 放弃，确认原值。
5. 在 Security 验证错误旧密不能改密，以正确旧密改密。按原厂流程退出并关机，切断电源后冷启动，验证旧密拒绝、新密放行。
6. 使用新密进入，改一项可恢复设置，按原厂 F10 确认并重启回读。再验证普通菜单保存。
7. 验证错误当前密码不能清除，以正确当前密码授权清除。冷启动后确认可以直接进入 Ai Tweaker，原厂 Administrator/User 仍能正常认证。
