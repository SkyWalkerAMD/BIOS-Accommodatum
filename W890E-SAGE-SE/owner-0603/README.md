# W890E-SAGE SE 0603 的 Security 改密动作与管理员认证

**原厂启动和认证路径已读回，改密组件回归通过。** 启动时的原生注册、当前管理员与选中项的接入仍缺板级构建输入。本轮未导出修改版 A5709.CAP。基线为 `9bdd3f875901b05fbe82dfbbd42e364771e0d853`，目标板号为 A5709，范围只有修改已有 Ai Tweaker 独立密码。

## 哪个原厂组件负责启动注册

从原厂 CAP 提取 Setup FFS `899407d7-99fe-43d8-9a21-79ec328cac21`。以可在原厂 HII 内按名称查到的 **CPU Fan Q-Fan Control** 为对照，问题号为 `0x2767`，所属表单为 `0x2764`。下列地址均为对应原厂 PE 的 RVA。[机器码、HII 核对程序](evidence.py) · [逐项读回](validation.json)

| 启动环节 | 0603 原厂读回 |
| --- | --- |
| 拥有 Security 表单 | Setup 初始化函数 `0x1afc` 读取本映像的 HII Package List，资源路径为 `HII/1/1033`。在 `0x1c77` 安装 ConfigAccess（Callback `0x2250`），在 `0x1c9f` 调用 `NewPackageList`。立即初始化和等待 SetupEnter 的路径均指向 `0x1afc`。 |
| 注册原厂问题 | `0x1cfc` 向内建初始化表传入刚取得的 HII handle 和类别 1。28 项中，第 21 项 `0xf7f0` 在 `0xf864` 调用模块内注册函数 `0x7c78`，将 `0x2767` 等 294 个问题号关联到处理函数 `0xf4b0`。 |
| 本轮的动作 | 原厂 Forms 内 `0xffd0` 出现 0 次。逐题解析单动作 HII 后，`0xffd0` 在 `0x271d` 上恰有 1 个带 CALLBACK 的 ACTION。宿主和 OVMF 由测试程序调用 `w890_register_password_change`，执行提取的原厂注册与分派代码并进入 `w890_menu_callback`。原厂 Setup 的启动表尚无这次调用。 |

本地本板源码、组件包、历史取证包和构建基线中，尚未找到生成该 Setup 的链接和资源目标，或向其他 DXE 开放此注册操作的匹配接口。`.lib` 和 HII 可以提供给同一 Setup 所有者构建。W790-ACE 1904 的 `config_callback` 在 `CHANGING` 调用 `manage_password`，这份 ACE 实现未提供 SE 的启动注册或登录接口。[构建输入和接入函数](../native-change-0603/README.md) · [本地材料清点](../inputs-0603/browser/local-inventory.json)

## 谁能证明是当前管理员选中的动作

在原厂 AMITSE 的提示路径 `0x67964` 中，`0x67c72` 调用口令比较函数 `0x4d80c`。原生比较结果可区分未匹配、User 槽和 Administrator 槽。随后 AMITSE 结合当前配置计算有效权限。已匹配且配置掩码不含位 2 时，`0x67d72` 后的分支将有效权限置为 2。因此值 2 的结果通知不能单独证明本次输入命中了 Administrator 槽。两种权限的通知都经 `0x10704` 安装并撤销空接口，未携带登录实例或选中项。`SetupEnter` 表示进入 Setup，`SystemAccess` 用于显示和灰显。[认证分支读回](evidence.py) · [原厂显示逻辑](../native-change-0603/tests/stock_dispatch.py)

原厂 AMITSE 在 `0x23e00` 以 `FORM_CLOSE` 调用 `0x3f414`。后者遍历表单中的控件，把各自的问题 ID 交给回调。因此回调参数中的问题 ID 本身也不能证明用户选中了该项。`W890_SETUP_OWNER.visit` 需要由所有者同时提供仍有效的管理员登录、当前 HII/FormSet/FormId、选中问题及表单代次。现有代码中的 `observe` 和相应失效事件来自测试程序。实机登录、切换用户、离页与刷新后的调用时序仍待原生接口落实。[接口](../native-change-0603/change.h) · [身份和选题测试](role_cases.py)

## 哪条登记路径生成同一份凭据

旧版 SE 三动作组件的 Security `0xffd0 / CHANGING` 可在独立凭据未配置时首次登记。Runtime02 提示输入及确认，`w890_management_action` 调用 `ap_set_password`，`w890_record_persist` 在写入前后读取私有变量。生成的 `AiTweakerPasswordW890V1` 使用 GUID `7aa1505b-ef11-4c41-9002-427f826903e6`、属性 `NV | BS`，长度为 128 字节。单动作组件要求已有启用凭据。其受保护页通过 Runtime02 同一份凭据核验输入。[三次启动的复现源码](check.py) · [持久化实现](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/9bdd3f875901b05fbe82dfbbd42e364771e0d853/W890E-SAGE-SE/0603-menu/lock_w890_sage/password_runtime02/source/record_store.c)

在原厂 CAP 及递归解出的 43 个不同 LZMA 数据流中识别到 27 个固件卷。变量名的 UTF-16LE 字节、厂商 GUID 和记录标识均为零命中。原厂 Ai Tweaker 的根引用 `0x0003 → 0x2713` 没有 CALLBACK 标志。以上读回未建立原厂入口与这份凭据的关系。[原厂读回和覆盖范围](validation.json)

## 可复现的验证

在 F 盘工程根目录运行下列 PowerShell 命令。它使用 Zig 0.14.1、QEMU TCG 和已核对哈希的 OVMF 镜像，报告默认写到 `.tmp-codex/w890e-0603-owner/readback.json`。公开检出使用 `W890E-SAGE-SE/owner-0603/check.ps1`，可传入 `--stock`、`--zig`、`--qemu`、`--ovmf-dir` 指定本地输入。

```powershell
.\local\tracks\W890E-SAGE-SE\owner-0603\check.ps1
```

| 执行环境 | 实际结果 |
| --- | --- |
| 既有改密测试重跑 | 131 项宿主检查、两次 OVMF 启动的 25 项检查通过。错 A、两次 B 不一致、Esc、明确拒写且读回原值均保留 A；成功提示在读回核对之后出现。 |
| 新增宿主检查 | 22 项通过。User、未知身份、回调与选中问题不符均拒绝。注销、切换用户或登录实例、改选、离页、离页重进、刷新发生在写前读回时，SetVariable 调用数为零，A 仍可用。 |
| 新增 OVMF 衔接检查 | 78 项通过（48 + 17 + 13）。第一次用此前发布的 `W890MenuFlow.QEMU_ONLY.efi` 在空白 VARS 上登记 A。第二次用同一 VARS，改密程序从既有登记读到 A，在受保护页验证 A，再经提取的原厂回调执行 A/B/B，写入一次，整条记录读回相符。第三次使用同一 VARS 重新启动。改密后重进及重启后均拒 A、接受 B，第三次写入零次。 |
| ASUS 原生菜单实板 | 本次无人工选题、原厂 Administrator/User 登录、物理断电或 FlashBack 操作记录。上表的身份、选题和导航由夹具提供。 |

## 继续原生构建所需的最小材料

一份与 A5709 0603 匹配的 **Setup/AMITSE 所有者扩展示例或板级构建片段** 即可着手继续。它需标明两处接口及其调用者。

1. Setup 取得本表单的 HII handle 后，如何加入类别 1 初始化、链接两份库、将单动作 HII 纳入 Setup 资源，或提供等价的受支持注册入口。
2. AMITSE 如何向这个所有者提供本次实际登录的管理员认证结果和当前选中控件，如何识别注销、用户切换、离页及 HII 刷新。现有 Ai Tweaker 受保护入口也需要能接收该浏览器的原生访问事件。

如果已有板上版本可以登记这份独立凭据并在 Ai Tweaker 入口验证 A，可提供**该版本的构建目标或扩展源码及与镜像对应的构建标识**，用于直接沿用其注册、会话及入口。只需构建接口与标识，输入口令在本地始终以 A/B 表示。

## CAP 与 USB BIOS FlashBack

原厂恢复件为 `recovery/0603/A5709.CAP`，67,112,960 字节，SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。原厂两层 RSA-2048 PSS/SHA-256 复核通过，含 Setup 和 AMITSE 的 DXE 卷位于签名覆盖范围内。原生接入尚未完成，本轮没有修改版 CAP、待签件或 FlashBack 候选，也未送签。FlashBack 对修改件的实际受理由实板记录。[原厂签名与覆盖校验](../capsule-0603/stock-signature.json)
