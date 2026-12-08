# ASUS Pro WS W890E-SAGE SE 0603 · 修改已有 Ai Tweaker 密码

以 `8d59b1bce1630f7f40a68480061c84b5f5dfb053` 为基线。本次交付一个 Security 菜单动作及其 x64 处理函数。离线测试已执行原厂 AMITSE 查找 ConfigAccess、原厂 Setup 注册和分派问题、SE 输入 A/B/B、写入并读回新凭据这条调用链。完整 ASUS 菜单中的人工选择、平台管理员认证和实板冷启动尚待验证。[逐项结果](validation.json)

## 新接入的调用环节

1. 在原厂 FormSet `7b59104a-c00d-4158-87ff-f04d6396a915` 的 Security 页 `0x271d`，生成一个带 CALLBACK 标志的 `EFI_IFR_ACTION`，名称为 **Ai Tweaker Password**，问题 ID 为 `0xffd0`。它位于原厂 Administrator Password 控件同一个 `GRAY_OUT_IF` 范围。九种显示语言均可解析标题和帮助，简体中文帮助提示用户修改已设置的 Ai Tweaker 密码。移除新增动作可逐字节还原原厂 Forms。[表单生成源码](form.py)
2. `w890_register_password_change` 是留给 Setup 所有者的注册入口。本版本由测试程序调用它。它用 `GetPackageListHandle` 和 `HandleProtocol(EFI_HII_CONFIG_ACCESS_PROTOCOL)` 核对 HII 所有者，并通过 0603 自己的按问题 ID 注册函数登记一个处理函数。原厂回调产生的 48 字节上下文包含 ConfigAccess 实例、浏览器动作、问题 ID、类型、值、输出请求及 HII handle。处理函数核对该上下文，再核对所属浏览器提供的活动 Security 控件、HII 代次和仍有效的平台管理员登录。在输入及提交期间，原有菜单组件通过同一观察接口复核该次会话。[接入源码](change.c) · [所有者接口及生命周期](change.h)
3. 在已有启用凭据时，`CHANGING` 调用本板 `w890_menu_callback` 和 Runtime02，顺次提示当前密码、新密码、确认新密码。`ap_set_password` 认证当前密码，`w890_record_persist` 检查写前记录，写入后重新读取并比较完整 128 字节。成功提示 `Done.` 在读回确认后出现。`CHANGED` 只确认动作。变量为 `AiTweakerPasswordW890V1`，GUID 为 `7aa1505b-ef11-4c41-9002-427f826903e6`，属性为 `NV | BS`。缺失或已停用的凭据无法从该动作登记或重新启用。[成功提示与持久化时序测试](tests/boots.py)

ACE 1904 的 `candidate06-menu/hii.c` 由 `config_callback` 在 `CHANGING` 调用 `manage_password`，在 `CHANGED` 返回。`platform_session_owned()` 检查浏览器循环深度、核心会话和服务生命周期。`lock_1904/core/password_core.c` 中的 `ap_set_password` 验旧后提交，`lock_1904/driver/services.c` 中的 `persist_record` 比较写前和写后记录。SE 复用自身已有的同源密码核心、输入和存储代码。SE 额外核对原生 HII 所有者，并在平台授权输入缺失时拒绝改密。

## 发起方及验证结果

| 环节 | 本轮实际执行 |
|---|---|
| 完整 ASUS 原生菜单 | 尚无用户在原厂 Security 页面选中新增动作或使用原厂 Administrator/User 登录的运行记录。 |
| 原厂机器码 | 从给定原厂 CAP 重新提取 AMITSE 和 Setup。AMITSE `0x3e424` 经 HII Database 和 Boot Services 定位协议，在 `0x3e4ed` 调用 ConfigAccess。Setup `0x7c78` 安装处理函数，`0x2250` 分派 `0xffd0`。宿主与 OVMF 均执行了上述原始指令。测试程序发起选题、提供键盘和登录身份。测试链接时重定位符号；AMITSE 仅执行本动作所需的错误及零 ActionRequest 返回路径。[原码范围和依赖](tests/stock_dispatch.py) |
| 宿主 | 11 个独立进程，131 项检查通过。错 A、确认不一致、三个提示处各按 Esc、明确拒写且读回原值，均保留原记录全部 128 字节，重进可用 A。换登录、刷新表单、HII/ConfigAccess 查找失败均拒绝。服务返回成功却未写入，或写后读回失败，均未显示成功。[逐项结果](validation.json) |
| OVMF | 两次独立启动，25 项检查通过。真实 HII Database 发布并导出单动作表单，HII String 读回标题。首次启动用合成的已有 A，经原厂分派改为 B，真实 GetVariable 再读回 128 字节；重进拒 A、受理 B。下一次使用同一份 VARS 冷启动，再次拒 A、受理 B。该测试使用 OVMF 的实际服务、GOP 和本板 Runtime02。[来宾源码](tests/guest.c) |
| 原厂 Administrator/User | 原厂 883 行固定分派表中，`0x271e`、`0x271f` 同指向原处理函数 `0xd604`，新增动作不占用这两项。原有四个密码控件的 IFR 字节保留。宿主验证分派、六个回调实参及独立变量隔离，原厂密码编辑器终点由夹具模拟。两类原厂密码的实际登录与修改留给实板验收。 |
| 既有回归 | 本轮另行通过 1,844 项密码核心断言、5 个 x64 对象编译、13 组 HII 发布事务、20 个独立进程的 393 项菜单检查，以及 5 次 OVMF 冷启动的 182 项检查。这些计数对应基线 `W890MenuFlow0603.lib`。[基线复跑记录](baseline-regression.json) |

## 构建输入与复现

将 `W890PasswordChange0603.lib` 与基线 `W890MenuFlow0603.lib` 链入同一所有者构建，以 `W890SecurityChange0603.hii` 作为其 Setup HII 资源。获取 HII handle 后、启用此菜单前，以同一所有者注册回调并绑定 Runtime02 的菜单保护函数。本件使用改密专用的单动作资源。三个管理动作的旧测试包使用同一问题 ID，集成时只选本件的资源。[改密组件](artifacts/W890PasswordChange0603.lib) · [单动作 HII 资源](artifacts/W890SecurityChange0603.hii) · [文件摘要](SHA256SUMS.txt)

在给定工程根目录执行以下 PowerShell 命令。它使用本机的 x64 Python、Zig 0.14.1、QEMU 及已锁定哈希的 OVMF 镜像，从给定原厂 ZIP 构建并验证两个交付件。结果位于 `.tmp-codex/w890e-password-change/results`。

```powershell
.\local\tracks\W890E-SAGE-SE\native-change-0603\reproduce.ps1
```

在公开仓库检出中使用 `W890E-SAGE-SE/native-change-0603/reproduce.ps1`。若工具或原厂件在其他位置，传入 `--stock`、`--zig`、`--qemu` 和 `--ovmf-dir`。库和 HII 的构建结果可逐字节复现。OVMF 每次改密生成新盐，验证报告会记录该次运行两次启动之间的 VARS 摘要衔接。测试使用公开合成输入，来宾磁盘和变量镜像仅在本机临时目录中生成。

## 原生集成还缺的输入

- **0603 的 Setup 集成入口。** 原厂镜像内能核对三处对问题注册函数的调用，现有材料没有提供把这次库和 HII 资源加入该 Setup 的板级构建目标，也没有展示已发布给外部 DXE 的等价注册协议。所需最小材料为匹配该构建的 Setup 扩展注册样例及其链接目标，或相应的 Setup 初始化、表单资源与构建片段。[原厂模块与本地构建材料清点](../inputs-0603/browser/README.md)
- **该次原厂会话的授权与选题来源。** 所有者须能从平台认证结果取得仍有效的 Administrator 身份，并从浏览器取得当前的 HII、Security 页、选中问题及刷新或离开事件。可提供与这版固件配对的接口声明和调用点，或能够核对这些值来源及失效时点的原厂实现片段。在原厂 AMITSE 中，读取 `SystemAccess` 得到 `EFI_NOT_FOUND` 后，同一路径也会写入表示管理权限的显示值 `0`。它用于原厂显示和灰显，不能证明刚通过了管理员认证。`SetupEnter` 只通知进入 Setup。测试里用于代替这两项输入的函数在 `tests/` 下。[原厂角色字节核查](tests/stock_dispatch.py) · [原厂表单及通知](../native-0603/interface/README.md)

## CAP 封装及签署

本次交付状态为 **Setup 构建输入，尚无修改版 CAP 或待签 CAP**。原厂 0603 的两层 RSA-2048 PSS / SHA-256 验证通过，包含 Setup 与 AMITSE 的 DXE 卷在签名覆盖范围内。本板选定入口为 USB BIOS FlashBack，修改件的实际受理需由实板记录。原厂恢复文件的 SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。[原厂签名验证](../capsule-0603/stock-signature.json) · [原厂启动注册、认证与登记凭据衔接核查](../owner-0603/README.md)
