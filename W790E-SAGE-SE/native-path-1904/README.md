# Pro WS W790E-SAGE SE · 1904 NATIVE12 原生菜单验证

**OVMF 实际执行了完整审查镜像中的 Provider 和 AMITSE。ASUS Security 页在该环境中没有安装，原生菜单发起的改密、清除、F10 保存及退出重进均待实板验收。** 本轮把执行停点定位到了具体的固件指令，并从同一镜像回读了两个管理动作的接收回调和变量写入路径。[一页实板验收表](1904-board-acceptance.pdf)

## 本轮实际运行

测试把完整原始 FFS（包括原 DEPEX 和校验）装入测试用内存固件卷。QEMU TCG 客体调用 PI DXE Services 的 ProcessFirmwareVolume、Dispatch 和 FV2.ReadSection，由 OVMF 正常决定哪些驱动可以启动。两个浏览器用例使用同一份已登记口令的回归快照的独立副本。每个用例均由独立 QEMU 进程运行。[客体源码](dispatch.c) · [运行器](probe.py) · [三次启动记录](evidence/dispatch.json)

| 启动 | 证据类别 | 观察结果 |
| --- | --- | --- |
| Provider + Setup 对照 | 审查镜像代码实际执行，夹具读取协议 | 原 Provider 发布协议，Query 返回 READY。OVMF 成功读取 Setup 的 PE，原生 DEPEX 的 10 个必需协议出现 6 个。第二次 Dispatch 返回 EFI_NOT_FOUND。已启动的目标驱动只有 Provider。HII 数据库中属于 ASUS Setup 的包列表、ConfigAccess 所有者均为 0。 |
| 加入原 AMITSE | 审查镜像代码实际执行 | AMITSE 从入口 RVA `0x5a0` 进入构造函数 `0x5f8`。查找 GUID HOB `3fca54f6-e1a2-4b20-be76-926b4b48bfaa` 后走入计时器后备分支。在 `0x7b8–0x7ce` 循环读取 I/O `0x508`。QMP 寄存器取样和 TCG 指令记录确认端口读取全 1，屏幕仍为 OVMF 启动画面。 |
| 加入原 AMITSE，移动模拟计时器 | 夹具配置 Q35，随后审查镜像代码实际执行 | 核对 Q35 ICH9 LPC 的 PCI 标识后，将模拟 PM 计时器映射到 `0x508`，读回确认计数前进。AMITSE 脱离上述循环，在 `0x7fd` 调 PI PCD.Get64，读取 `914aebe7-4635-459b-aa1c-11e219b03a10` 的 token `0x0a`。OVMF PCD 报 `Service.c(1623): MatchGuid != NULL` 断言。夹具枚举到 1 个 PCD 命名空间，本板匹配 0 个。调用后的 `0x800` 及浏览器主函数 `0x1034` 均未进入。 |
| 两次浏览器用例结束 | 测试夹具读回真实 OVMF VARS | 启动前后都读回已启用的第 2 代凭据。完整 128 字节一致。此处的原生菜单管理动作执行次数为零。 |

Setup 的四个缺失依赖 GUID 按原 DEPEX 顺序为 `fd480a76-b134-4ef7-adfe-b0e054639807`、`83e72b1e-6842-407c-96c3-6bdee8255034`、`07e53e7b-e480-480d-b74d-21ae179b7178`、`9851740c-22e0-440d-9090-ef2d71c251c9`。因此即使浏览器的计时器已满足，也同时缺少原 Setup 菜单所有者和浏览器所需的平台 PCD 数据。协议方法的解释见 [EDK II PI PCD 接口](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/PiPcd.h)。

## 从 Security 到持久化

以下各步均为**本轮静态核对**。地址是各自 PE 的 RVA，验证器从完整审查镜像重新解包、校验三份 PE，并读取表项、指令、相对目标及 GUID。[验证源码](bindings.py) · [逐项读回结果](evidence/bindings.json)

| 环节 | 镜像中的路径 |
| --- | --- |
| 谁安装 Security | 基础 Security 表单 `0x271e` 及 Ai Tweaker 根表单 `0x2714` 都在 Setup 的 HII 资源。Setup 为协议 `dbc9fd21-fad8-45b0-9e78-27158867cc93` 注册通知，回调 `0x1078` 调 `0xc34`。在 `0xdaf` 安装 DevicePath 与 ConfigAccess，在 `0xdd7` 用同一所有者句柄执行 HiiDatabase.NewPackageList。原平台 Administrator/User PASSWORD 项为 `0x18/0x19`。 |
| 谁加入两个 ACTION | NATIVE12 Provider 核对已加载的 Setup 和 AMITSE、浏览器空闲状态、HII 所有者及其 Callback/RouteConfig。在 `0x773c` 调用表单插入函数，用 HiiDatabase.UpdatePackageList 在原 Security 表单加上 `Ai Tweaker Password`（`0xffe0`）与 `Clear Ai Tweaker Password`（`0xffe1`），重新导出核对。完整审查镜像的静态 IFR 中，这两个 ID 均为空闲。 |
| 谁接收操作 | AMITSE 回调适配器取得 HII 包所有者，在 `0x2840d` 获取该句柄的 ConfigAccess，再从 `0x28456` 调其 Callback。Setup 安装的回调为 `0x1a75f8`。在有效浏览器会话中，CHANGING 调 Provider.Manage，两个 QID 的 clear 参数依次为 0、1。随后的 CHANGED 返回成功，ActionRequest 为 NONE。 |
| 成功怎样写入 | Provider 控制台要求当前口令。改密要求两次新口令一致，清除要求按 Y。两个核心函数进入同一 commit。持久化函数先比较现有记录，然后在 `0x49ef` 调 RuntimeServices.SetVariable，变量名 `AiTweakerPassword1904`、GUID `750e9d9d-f2d8-4e14-9b53-8923a7190461`、属性 `0x03`、长度 128。它在 `0x4a8d` 读回并比较内容，成功后才返回。清除会提交显式禁用记录。 |
| F10 保存什么 | AMITSE 热键表 `0x6ccb8` 的扫描码 `0x14` 绑定 `0x330a8 → 0x1422c → 0x1425c`，后者进入 NATIVE12 的保存包装函数。一般设置的存储区迭代器按描述符直接调用 SetVariable 或走 HII ConfigRouting.RouteConfig。Setup 的路由入口为 `0x1a7aa4`，原路由体经 ConfigToBlock 在 `0x27ec` 提交一般设置变量。密码动作已在 CHANGING 内完成自己的写入。F10 报错后是否能进入、界面如何反馈，须单独记录。 |

## 历史回归与本轮重跑

基线 `40270c1` 保留上一轮四次冷启动的 238 项结果，更早的两次启动为 82＋87 项。本轮从空白 VARS 模板重跑相同的四个 QEMU 进程，分别通过 40、102、42、54 项。每次启动，审查镜像的 Provider 二进制都实际启动并接受状态查询。下表的键盘口令动作由**测试夹具**执行，它编译冻结的密码界面和核心源码，通过标准 OVMF 变量服务读写。[历史报告](../validation-20261208/persistence/README.md) · [本轮逐次结果](evidence/regression/result.json) · [关机后 VARS 读回](evidence/vars.json)

| 本轮动作 | 夹具执行和读回 |
| --- | --- |
| 授权改密、退出重进 | 从 A 改为 B。新会话重新锁定，下次启动 A 被拒绝，B 有效。 |
| 错误旧密码、取消、写入拒绝 | 改密和清除都测了三种情况。错误旧口令、Esc/取消和单次写入被 OVMF 拒绝后，活动记录逐字节保留，B 仍可解锁。 |
| 授权清除、关机重进、重新登记 | 用 B 授权清除，第 3 次启动读回禁用的第 3 代记录。此时允许直接进入，输入旧 B 不会产生授权。登记 C 后，第 4 次启动 A/B 均被拒绝、C 有效。第 3、4 次关机快照中的第 4 代记录完全相同。 |
| 保存失败的边界 | 另行重跑 6 项内存服务测试。明确拒写、回读与写前一致时，旧口令可重新认证。驱动报错但已落盘、报告成功却未提交、写后不可读、写前记录不符等不确定结果进入故障状态。通用 F10 失败对已成功写入的凭据没有已验证的回滚保证。[六项测试记录](evidence/storage.json) |

实板执行人与实测结果均待填写。验收表逐项覆盖菜单出现、授权与拒绝、F10、整机断电、清除后重进及重新登记。[下载一页 A4 验收表](1904-board-acceptance.pdf)

## 复现

在公开仓库根目录，用 Windows x64、Python 3.11 或更高版本、Zig 0.14.1 及记录中固定的 QEMU/OVMF 运行。默认工具目录为 `.tmp-codex/W790E-SAGE-SE/tools`，含 `qemu` 和 `zig-x86_64-windows-0.14.1`。运行器会在 F 盘工程下另建目录，打印所有结果的位置。也可用 `--tools`、`--work` 指定同一 F 盘工程的已有工具和工作目录。

```powershell
python -B .\W790E-SAGE-SE\native-path-1904\replay.py
```

静态核对只需要 Python 和审查包。下例从工程根目录运行。

```powershell
$board = 'W790E-SAGE-SE'
$out = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE/standalone'
New-Item -ItemType Directory -Force $out | Out-Null
python -B "$board/native-path-1904/bindings.py" --baseline "$board/validation-20261208" `
  --review "$board/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip" --out "$out/bindings.json"
```

真实运行会重新生成口令盐及 OVMF 变量，因此 VARS 摘要按同一次运行的相邻快照校验。CPU 取样时的指令位置也会浮动。运行器检验驱动身份、停点、旧凭据及快照的实际内容。公开产物使用合成测试数据，原始 VARS、主机路径、调试转储和一次性口令没有放入运行结果。

完整审查镜像 SHA-256 为 `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02`，公开 ZIP 为 `79bd7108f527288c7033206c46755c25e76ae46ff85ea3042f16f757e5542857`。本轮沿用该未签名审查镜像，NATIVE13 RAMTEST09 和 Provider15 的分类仍为测试组件。[本轮文件 SHA-256](../native-path-SHA256SUMS.txt)
