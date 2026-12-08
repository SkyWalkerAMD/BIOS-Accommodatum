# ASUS Pro WS W790E-SAGE SE 2003

基线为 [ba967f6](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/ba967f673bfa351ad9e0169d2e38fc2792550b66)。本轮的标准 x64 OVMF 四次启动包含两次原厂组件跟踪、两次测试程序在同一份 VARS 上设定、改密及冷启动读回。另用 IA32 PEI 和 x64 DXE 混合平台验证本板原厂 HOB、密码服务注册及原始闪存映射。各结果保存版本、输入、组件 SHA-256、原厂 RVA 和 HII 所有者计数。[标准平台与口令结果](result.json) · [混合平台对照](mixed-result.json) · [混合平台与只读原厂闪存](mixed-rom-result.json)

## 原厂代码和平台数据

2003 主 PEI 卷和恢复 PEI 卷各有一份 PcdPeim 数据库。两份都把命名空间 914aebe7-4635-459b-aa1c-11e219b03a10 中的外部 token 0x0A 映射为 UINT64 PCIe ECAM 基址 0x80000000，分别对应本地 token 64、20。2003 DXE 数据库在该命名空间下没有这条映射。

第一次原厂启动使用正常的 OVMF PCD 服务。测试平台保留既有 PCD 条目、零初始化数据和所有可执行段，并在启动前加入上述 ECAM 映射。Q35 的实际 ICH9 PMBASE 移到 0x500 后，原厂 AMITSE 的 0x508 定时器向前计数。TCG 追踪到原厂 0x8fd 调 Get64 后返回 0x900，再执行 0x907。只读 QMP 在同一进程内读到原厂模块 RVA 0x838c0 保存的 64 位值 0x0000000080000000。随后 0xa07 的 GetPtr 遇到缺失的第二个命名空间。

第二次原厂启动加入本版主 PEI 数据库中 e7ccb2db-c180-4b42-8604-4689a7f610ad 的 token 2 原始默认值。它是 152 字节全零的 VOID*，属于 PEI 初始数据。测试使用本版 AMITSESetupData 的完整原厂 FFS、两个 PCD 默认值以及原厂组件原有的 DXE DEPEX。实测 GetPtr 和后续 GetSize 均返回，原厂 AMITSE 发布自己的 HII 包和 EFI_FORM_BROWSER2_PROTOCOL。随后重新枚举时，LoadedImage 中仍有原厂 AMITSE，且一个 FormBrowser2.SendForm 指针落在该映像内。原厂 Setup 的 HII 包与 ConfigAccess 所有者计数均为零。

| 消费者和协议 | 原厂提供者与安装调用 RVA | 标准 x64 OVMF 证据 |
| --- | --- | --- |
| Setup · fd480a76 | RegAccessDxe · 56d60ee4 · 0x11b2 | 静态核对。它等待下列两项协议，DXE 未加载它。 |
| Setup · 83e72b1e | SiliconDataInitDxe · fe9af6aa · 0x1329 | 原厂程序实际启动并返回 EFI_NOT_FOUND。Q35 的 PI HOB 表缺少 7650a0f2-0d91-4b0c-923b-bdcf22d16435。 |
| Setup · 07e53e7b | CsrPseudoOffsetInitDxe · 41fa68ea · 0x13ba | 原厂程序实际启动并返回 EFI_NOT_FOUND。Q35 的 PI HOB 表缺少 5921e6f4-d672-45ca-bff1-3447a41e214a。 |
| Setup · 9851740c | CmosDxe · 3237418a · 0xdb9 | 原厂程序实际调用 InstallMultipleProtocolInterfaces。OVMF 的注册日志、UEFI 协议到达通知和 Setup 的缺失掩码从 0x234 降到 0x034 均已记录。 |
| PasswordSupport · 33381f15 | 98584c0b · 0x20cc | 静态核对。其入口还需 755b6596。原厂 cbc59c4a 能在 0x12fd 注册后者，自身又依赖 RegAccessDxe。实测 PasswordSupport 的缺失掩码为 0x2。 |

协议和文件的完整 GUID 见结果文件。标准 x64 OVMF 缺少这两个 GUID HOB，下一段的混合平台用于实测生成过程。

## 原厂 PEI、DXE 与只读闪存

Debian Bookworm 的 OVMF 提供 IA32 PEI 和 x64 DXE。实测从本板 2003 CAP 取 SiliconDataInitPeim 和 CsrPseudoOffsetInitPeim 两个原厂 FFS，由平台正常调度。进入 DXE 后通过标准 PI HOB 表读到两个目标 GUID，并依次收到 CmosDxe、SiliconDataInitDxe、CsrPseudoOffsetInitDxe、RegAccessDxe 的真实协议通知。Setup 的十项 DEPEX 均满足。原厂 Setup 常驻，执行到 0x1418 登记发布通知，原厂 AMITSE 同时拥有 HII 包和 FormBrowser2。

在普通 pflash 映射中，cbc59c4a 实际安装了密码服务的上游 755b6596。98584c0b 进入原厂备份区查找函数，但 QMP 证实物理地址 0xff114000 没有映射，原厂安装调用未到达。对照实验用 QEMU 的只读 PC ROM 设备，在 0xfc000000 至 0xffbfffff 映射 2003 CAP 的完整低 60 MiB，顶端 4 MiB 用于 OVMF 测试平台。物理 0xff110000 起的 64 KiB 备份区全部取自官方 CAP，同次启动的内存树和地址读回均匹配。此时原厂 98584c0b 执行 0x20cc，真实注册 33381f15，PasswordSupport 的 DEPEX 缺失数降到零。该只读实验用于原厂初始化。跨进程的凭据持久化另用可写 OVMF VARS 验证。

在这次只读原厂 ROM 启动中，原厂 PasswordSupport 实际执行入口 0x564、主函数 0xf50，到 0x8c3 查找辅助协议 17843a87-5ec9-4ad4-be5e-e9eeea706525。其本版提供者 b11e930d 已加载，在 0x757 读取 SIBoardItemControl 后沿 0x75d 的错误分支返回，注册点 0x7b1 未执行。PasswordSupport 随后沿 0x8d0、0x1338 返回，枚举时没有常驻。继续验证这个控件需要主板正常初始化产生的 SIBoardItemControl；本测试只读原厂备份区。

原厂 Setup 通过 0x1426 为 dbc9fd21-fad8-45b0-9e78-27158867cc93 登记回调 0x10cc。2003 混合平台在最后一次快照中尚未发布这条 BDS 通知，Setup 自己的 HII 表单与 ConfigAccess 均为零。原厂 Security 页按键、Administrator/User 的编辑以及 F10 保存仍待能完成本版原生 BDS 连接流程的平台验收。实际进入独立口令设置、改密和冷启动验证的是下述测试程序，两次合计通过 107 项来宾检查。

## 2003 独立口令测试

两个独立 QEMU 进程均先加载本板原厂 Setup，通过 EFI_HII_PACKAGE_LIST_PROTOCOL 读回 Security 0x271e 的 Administrator/User ACTION 0x271f、0x2720，以及 PASSWORD 0x18、0x19。后两项实际绑定 0xf013、81 字节的 AMITSESetup。已核对两条 ACTION 在本版 Setup 固定表中均指向原厂 0x9268。原厂 UI 的操作尚待验证。

测试程序从该 CAP 取 Security 的 FORM 描述符和 Administrator 的 ACTION 描述符，在单独的测试 formset 中使用本版空闲的 0xffe0 和测试文本。它安装并从真实 HII 数据库回读测试 ACTION，按包的所有者找到自己的 ConfigAccess。程序通过这个回调发起设置 A 和授权改为 B。保存使用真实 OVMF SetVariable，独立变量 AiTweakerPassword2003Test 位于 9e66dad5-19f3-4285-a712-cce74a8f96b0，属性为 NV 和 BS。通用校验算法使用随机盐、600,000 轮 PBKDF2-HMAC-SHA256。EFI_RNG_PROTOCOL 提供实际测试熵，原厂 AMITSESetup 在操作前后均检查为 EFI_NOT_FOUND。

初次设置和授权改密后，退出重进验证 B 可授权、A 被拒绝。第二个 QEMU 进程使用同一 VARS 启动，读回有效的第二代记录，初始会话已锁定，B 可授权、A 被拒绝。分别通过 55、52 项来宾检查，包含每个 HII 包的边界检查。回调与独立变量属于测试程序，未生成 2003 上板镜像。

## 复现

在项目根目录的 PowerShell 执行。默认工具目录使用项目 F 盘缓存中固定的 QEMU、OVMF、Zig 0.14.1。仓库发布目录为 W790E-SAGE-SE，开发目录为 local/tracks/W790E-SAGE-SE。以下命令在两种布局自动选择本板脚本。具有相同摘要的本版原始 CAP 也可显式传给 --stock。

~~~powershell
$board = if (Test-Path 'local/tracks/W790E-SAGE-SE/platform-2003') { 'local/tracks/W790E-SAGE-SE' } else { 'W790E-SAGE-SE' }
$run = Join-Path $board 'platform-2003/run.py'
python -B $run
~~~

最短单项复现使用同一脚本。--only native 跑 Get64 和原厂存储读回，--only services 跑五个提供者的核对、原厂调度及浏览器常驻验证，--only credential 跑原厂控件读回和两个冷启动上的独立口令测试。--only mixed 和 --only mixed-rom 分别复现两次混合平台启动，--deb 可指定 Debian Bookworm 的 ovmf 软件包。默认从 .tmp-codex/W790E-SAGE-SE/platform/ovmf-bookworm.deb 读取。软件包校验值为 e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e。输出及本地日志均在 .tmp-codex/W790E-SAGE-SE/platform/2003 下。源码复用了仓库中冻结的标准 UEFI 声明、观察工具和无板型依赖的口令核心，唯一主板固件输入为 SE 2003 原厂文件。

| 输入或产物 | SHA-256 |
| --- | --- |
| 原厂 2003 ZIP | d093fb2a045633eb7285a45606ea1548d9250982e266f7480193296ed8231845 |
| ZIP 中的原厂 CAP | a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4 |
| 主 PEI PCD RAW | 99c3160c3442afd07eb2fdb504c25f63b92b47019e211f2ef590b9b39504974f |
| 恢复 PEI PCD RAW | 752b4896d13fb5f09ad5aa9bae1705a1cd71a09195a5a7dbbfc34c7562c9cc5c |
| 单条 PCD 的 OVMF CODE，仅用于 Q35 | c5f491455c4fc14890687d077b46880843a2c8ab679de451e6c4c56a204ca44b |
| 两条 PCD 的 OVMF CODE，仅用于 Q35 | 12bf29a34b628f2a2f86e69bc5478539330cc81d84fd87f7ff844e7748b6939b |
