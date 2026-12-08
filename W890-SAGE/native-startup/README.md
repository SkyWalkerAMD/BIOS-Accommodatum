# ASUS Pro WS W890-SAGE 0603 原生菜单启动复查

本板原厂 Setup 在 QEMU 中的九项启动依赖已实测满足 **八项**。读到的最后一个新增依赖是 `83e72b1e-6842-407c-96c3-6bdee8255034`。剩余的 `fd480a76-b134-4ef7-adfe-b0e054639807` 能定位到原厂发布代码。它的提供者和原厂 AMITSE 都在读取本板局部 PCD token `0x20` 时遇到 OVMF 的数据宽度断言。尚未进入可交互的 ASUS Setup，独立密码的原生鉴权发起组件也尚无运行记录。[分阶段来宾记录](chain-result.json) · [独立复验](qa/startup-rerun.json)

基线为已发布提交 `22d8cb853620367259d5acf8d5f91cfc5b15415b` 和非 E 型号的原厂 0603 CAP。CAP 为 67,112,960 字节，SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。同尺寸、同版本的 W890E-SAGE SE 原厂 CAP 在板型检查处返回 1。[基线与异板复测](qa/vm01-rerun.json)

## 两个服务由谁发布

| 组件与证据 | 驱动加载 | 服务注册与分派结果 |
|---|---|---|
| 原厂 DXE `fe9af6aa-17f9-4a67-b009-e37579385de5`。原厂代码从 HOB `7650a0f2-0d91-4b0c-923b-bdcf22d16435` 复制 912 字节，再调用 `InstallProtocolInterface`。 | 无本板 HOB 的 x64 VM 中，驱动被加载并返回 `EFI_NOT_FOUND`。在加入实测初始 HOB 的 VM 中，单独分派该驱动可正常返回。 | 已收到 `83e72b1e…` 安装通知。通知中按原厂 DEPEX 顺序逐一调用 `LocateProtocol` 得到 `110111111`。分派返回后再次查询，第一项存在，第二项缺失。 |
| 原厂 DXE `56d60ee4-5ccf-485c-bbbb-fedae2b24146`。它先查找 `83e72b1e…`，最终在 RVA `0x115E` 调用 `InstallMultipleProtocolInterfaces` 发布 `fd480a76…`。 | 在两驱动试验及额外加入 Setup 的试验中，均取得该驱动的装载记录和栈中返回地址 `0x1D43 / 0x144E`。 | 最后确认成功的是中间协议 `76c8dfce-9908-4fc2-982f-6c0302dc2f6c` 的安装。接下来的 `Get64(0x20)` 触发断言。两次均未收到 `fd480a76…` 通知，Setup 表单包也未登记。 |
| 原厂 AMITSE `b1da0adf-4f77-4070-a88e-bffe1c60529a`。全卷试验同时提供原厂页面数据、Setup 及两个配套 DXE。 | 第一项服务注册后，PI 分派到 AMITSE。AMITSE 在等待结束后也能发布同一个中间协议，停点的原厂返回地址为 `0x7653 / 0x69A6`。 | 三个停住的组合中，CPU 均采样于 OVMF PcdDxe RVA `0x112C`，调试输出均指向 `Service.c(413)`。25 秒是最大观察窗口，断言本身已提供具体停止原因。 |

以上 VM 记录包含标准 PI 分派、UEFI 协议通知、对本板 HII formset 的登记监听以及 QMP 只读采样。每组均从一份新的 VARS 开始。原厂 FFS 的身份、协议安装调用及条件另由原厂代码检查和回放验证。[原厂组件分析](providers/ownership.json) · [原厂代码回放](providers/replay.json)

**原厂代码回放中，两项服务都已注册。** 用本板原厂 PcdPeim 的入口和 383-token 数据库生成 PCD HOB 后，在 Unicorn 中依次运行原厂 PcdDxe、`fe9af6aa…` 和 `56d60ee4…` 的完整入口。第二个驱动从本板 PcdDxe 读回 `Get64(0x20) == 0`，申请页并用 `Set64(0x20)` 保存该页的地址，随后注册 `fd480a76…`。PCD 数据、PCD 的读写与协议表均来自原厂代码。UEFI 启动服务、分配器与计时器由回放模型提供，菜单交互仍以真实浏览器观测为准。[原厂 PCD 与两个 DXE 的回放结果](providers/chain-replay.json)

## PEI 交接怎样复现

测试分两台架构不同的 VM。第一台使用 IA32 OVMF，在正常 PEI 分派中运行原厂 PE32 PEIM `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f`。未加入它时，四份指定 HOB 均缺失。加入后，IA32 读取器观察到唯一的 912 字节 HOB 和三个已验证全零的有效区，长度分别为 289、2664、348 字节。只读观察器检查各自长度和内容后导出，排除对齐填料。4,213 字节交接输入 SHA-256 为 `f0996739eca13447a7b0f316060e4dc809ab7427f9d93a031ebe3b26b7223f23`。[IA32 独立对照](qa/reader-rerun.json)

第二台使用 x64 OVMF。一个项目自有的测试 PEIM 读取上述输入，用正常 `CreateHob` 重建四份**初始** HOB。两个厂商协议只能由参与实验的原厂驱动发布。后续原厂 PEIM 会在板数据 `+0x384` 写入本次启动的地址，其现场状态未跨 VM 复制。早期交接重放与整块主板从上电启动是不同的证据层。[PEI 交接源码](hob_handoff.c) · [本板后续写者](providers/ownership.json)

## 浏览器停点与继续验证的输入

1. 在默认 Q35 上，ICH9 PMBASE 寄存器为 `0x601`，计时器在端口 `0x608` 递增。本板 AMITSE 等待的端口 `0x508` 读到 `0xffffffff`。通过标准 PCI Root Bridge I/O 将虚拟芯片组的 PMBASE 设为 `0x501` 后，`0x508` 开始计数，原厂代码越过等待。
2. 两个原厂调用点随后使用普通 EDK II PCD 协议 `11b34006-d85b-4d0a-a290-d5a571310ef7`。原厂 `Get64(0x20)` 请求 8 字节，Q35/OVMF 自己的 `GetSize(0x20)` 实测为 4。F2、向下键前后的帧摘要不变，CPU 仍停在断言处。此前注册 FormBrowser2 的所有者是 OVMF 的 `SetupBrowser.efi`。[两次冷启动、PCD 实测及按键采样](browser/result.json)
3. 继续所需的是**能够在同一来宾内正常初始化本板 PCD 的离线平台**，例如可启动本板 DXE 的虚拟固件，或足以重建这套平台的 BSP 和 DSC/FDF。可用输入须让本板 383-token 的 PcdPeim 数据库和配套 PcdDxe 服务同一组调用者，局部 `0x20` 应是可读写、初值为零的 UINT64。原厂代码可在其中保存该次启动新分配的页地址。已有 CAP 中的 75-token 数据库把同号项定义为 1 字节，383-token 表的 338 条 DynamicEx 映射中没有该项。已经单独定位两份数据库和驱动，无须再提供相同 CAP。[数据库及原厂调用](browser/README.md)

在组件回放中，AMITSE 的正常入口查到了 `83e72b1e…` 和中间协议 `76c8dfce…`，随后从 RVA `0x67B5` 请求标准 `EFI_HII_STRING_PROTOCOL`。该请求是简化回放模型的边界。在 QEMU 中 HII String 已存在，实际观测到的停点是上述 PCD 断言。[回放的 HII 请求记录](providers/chain-replay.json)

取得兼容环境后，首个可验收事件是 VM 内 `fd480a76…` 真正注册，随后检查 Setup 的本板 HII formset `7b59104a-c00d-4158-87ff-f04d6396a915`、厂商浏览器所有者与实际按键。

## 密码和保存的证据层

| 验收项目 | 本轮结果 |
|---|---|
| VM01 应用。登记、错密、旧密授权改密和清除、冷启动读回、重入重新上锁、失效授权、Esc 和 F10 | 从已发布的同一 EFI 重新执行 7 次冷启动，37 组通过。F10 写入的字段是测试前端的变量，宿主直接回读 pflash。 |
| 原厂代码回放。Security、REF、左右页签、子页图、热键 | 再运行 14 项原厂代码回放与 17 项组合回放。原厂 Security `0x271D` 的 Administrator/User 控件回调为 AMITSE `0x230C4`。根表单 Q3 的普通引用经 `0x22D2C` 通向 Ai Tweaker `0x2713`。页签控件为 `0x22E64`。组合回放的独立口令门控由测试调度者调用。[回放范围](../native/README.md) |
| 可交互 ASUS Setup。原生登记、鉴权发起者、错密/正密、重入重新上锁 | 停在浏览器初始化，未取得用户操作到原生鉴权的调用记录。 |
| 可交互 ASUS Setup。左右页签和子页直达，原厂设置 F10 冷启读回、Esc 放弃、撤权阻止提交 | 尚未进入这些页面。原厂变量没有实测写入。 |
| 可交互 ASUS Setup。独立改密和清除冷启读回，原厂 Administrator/User 设置、认证、清除 | 未验收。原厂密码控件的注册可由回放确认。 |

## 最短复现命令

在本地工程根目录执行。默认命令只启动一次 x64 QEMU，用实际原厂浏览器复现 PCD 停点，记录 F2 和向下键的结果。另两条分别重跑计时器对照和完整服务链。[单次冷启动记录](stop-result.json)

```powershell
python -B local/tracks/W890-SAGE/native-startup/run.py
python -B local/tracks/W890-SAGE/native-startup/run.py browser
python -B local/tracks/W890-SAGE/native-startup/run.py chain
```

公开检出将上述相对路径改为 `W890-SAGE/native-startup/run.py`。在其他机器上显式传入本板原厂包、Zig 0.14.1 与带配套 share 目录的 QEMU 11.1.0。默认输出位于项目的 `.tmp-codex/W890-SAGE-native02/run`，复现所需的 OVMF CODE、空白 VARS 及输入镜像 SHA-256 均在运行报告中。使用 Python 3.11 或更新版本。Unicorn 2.1.4 仅用于另行执行原厂代码回放。

```powershell
python -B W890-SAGE/native-startup/run.py chain --firmware $stock --zig $zig --qemu-dir $qemuDir --work $work
```

## 产物

三份公开二进制均由这里的 C 源码重建。携带原厂 FFS 的诊断卷、OVMF CODE、pflash 与原始寄存器日志只在本地实验中生成。本轮交付类型为离线诊断程序及源码。可刷写的修改版 CAP 尚未生成。[SHA-256 清单](SHA256SUMS.txt)

| 产物 | 类型 | 字节 | SHA-256 |
|---|---|---:|---|
| [HOB 读取器](artifacts/W890-HobReader-IA32.efi) | IA32 EFI application | 4608 | `3c5299d1a616a4e77bfdd7caa8539f031b403c98323c1d9f5d0b9472d1518caa` |
| [初始 HOB 重放器](artifacts/W890-InitialHobReplay-X64.efi) | x64 PE32+，以 PEIM 分派 | 3584 | `af82a2c0c9cca1b3eebeacba6011781e3be03898f1d1358339b690e8ac5aa7c9` |
| [服务和 HII 观察器](artifacts/W890-Services-X64.efi) | x64 EFI boot-service driver | 5120 | `4e88df180fecb79e237def1cd72016652b909978ce2a1a42a809af3194fc1d94` |
