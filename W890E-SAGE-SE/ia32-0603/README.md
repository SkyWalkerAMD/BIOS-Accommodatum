# ASUS Pro WS W890E-SAGE SE 0603 冷启动对照

SE 原厂平台 PE32 版 `SiliconDataInitPeim` 在 IA32 OVMF 中按原始依赖执行，生成了 1 条目标 HOB。全新冷启动复核得到相同的 912 字节。在另一套 IA32 PEI、x64 DXE 混合 OVMF 中，SE 原厂 DXE 收到本次启动的 HOB，注册了第一项板级协议。两项结果都来自 QEMU 来宾实际执行。[IA32 启动记录](results/ia32-results.json) · [跨阶段记录](results/handoff.json)

本板源码及原厂输入识别沿用提交 [b633f00](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/b633f00835d8c4a5251662d0e1229a9068d570b7)。

## IA32 组件对照

两组均用 QEMU 11.1.0、Q35、TCG、`-cpu max`、1 个 vCPU、512 MiB 内存、禁用网卡和同一只读 EFI 读取器。以新 QEMU 进程和空白 VARS 副本交替运行对照一、实验一、对照二、实验二。对照组 CODE 逐字节等于原始 IA32 OVMF。实验组从 SE 0603 CAP 取出完整平台 FFS，加入 OVMF PEI 卷的空闲区。最终 CODE 解压回读时，只有该 FFS 所占字节发生变化。原始 DEPEX 等待的 PEI PCD PPI 为 `01f34d25-4de2-23ad-3ff3-36353ff323f1`。[构件身份及两组配置](results/ia32-results.json)

| 新进程、全新 VARS | 平台 PEIM 执行 | 从 PHIT 到 END 的条目数（含 END） | 目标 HOB 数 | PI HobLength | 有效载荷 |
| --- | --- | ---: | ---: | ---: | ---: |
| 原始对照一、二（各次） | 否 | 76 | 0 | — | — |
| SE 平台 PE32 一、二（各次） | 是 | 83 | 1 | 936 字节 | 912 字节 |

目标 GUID 为 `7650a0f2-0d91-4b0c-923b-bdcf22d16435`。读取器从真实 UEFI 配置表找到 PI HOB 列表，按每条记录的类型与长度遍历到 END。它分别对每个命中的 GUID 头之后的字节计算 SHA-256，长度和内容均由来宾决定。主机随后暂停该来宾，通过 QMP 回读物理内存，独立解析并计算摘要。两次实验的有效载荷 SHA-256 均为 **`8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3`**。另从本板原厂 PE32 的参数传递读取到申请值 912，加上 PI GUID 头 24 字节，恰好等于实际 HobLength，末尾对齐未增加字节。[原厂申请长度与实测长度](results/payload-extents.json)

另一组新进程用 QEMU TCG 执行跟踪，先从加载器校准原厂 PE32 的实际重定位地址，再对照执行流和暂停后的物理内存。阳性看到原厂 PEIM 入口、HOB 创建函数、目标查找未命中、`CreateHob` 返回后的成功分支和载荷初始化。仅在目标创建路径上归因这次调用。PI 列表中唯一命中是从 0 开始的第 74 项。含头的 936 字节整条 HOB 的 SHA-256 为 `a35ac73a7d01fadd4f3982b72f9e67809287c9240b8f49ef6f75bca062673221`。原始对照在相同观测地址上的执行次数为 0。[独立执行轨迹与内存回读](qa/README.md)

### 固件身份

原厂两份 PEIM 的 FFS GUID 均为 `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f`。本次实验装入平台 PE32，FSP-M TE 保持在原厂 CAP 中供鉴别。

| 输入或产物 | SHA-256 |
| --- | --- |
| SE 原厂 0603 CAP | `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` |
| 平台 IA32 PE32 完整 FFS，3,394 字节 | `bce466f18cc951556aafe75bc86490713bb0a61ef83dddf59007cbaf765a1435` |
| FSP-M IA32 TE 完整 FFS，2,754 字节 | `f5e930c95d339e3c8d1355a5e7cbab45b511c08d01373c19a074e89a2310fdd2` |
| 原始 IA32 OVMF CODE / 对照组 | `c8161f6e8464778e13795297e87f5e83cf97c8987480eea1d80742f6c98c18a9` |
| 加入 SE 平台 FFS 的 IA32 OVMF CODE | `9c23292e010c9ab8762703c1fddf20e5f2c5f07c6e7cf82ac0d7c559ab5d3193` |
| 空白 VARS 模板 | `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e` |
| QEMU 可执行文件 | `47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd` |
| [IA32 EFI 读取器](results/W890E-HobReader-IA32.QEMU_ONLY.efi) | `617a0a9b3ef63314ad37e88358d074edcc854a0da71caa629bc6916b90237616` |
| [x64 EFI 交接观察器](results/W890E-HandoffObserver-X64.QEMU_ONLY.efi) | `b4a0ba816c00bed7538c17db335b39f9ae4a8c816df81f53de1d47ed1f1a4b7d` |

## 同次启动的 IA32 PEI → x64 DXE 交接

混合 OVMF 的 PEI Core 机器码类型为 `0x014c`，DXE Core 为 `0x8664`。双方使用同一空白 VARS 和 SE 原厂 x64 拓扑驱动 `fe9af6aa-17f9-4a67-b009-e37579385de5`，其完整 FFS 摘要为 `5b531e4668254663e02a32c0eb438b96059214e3559f16e09b5d807b5f365ebb`。在本次正常 PEI→DXE 交接后，观察器读取 DXE 配置表，在监听器就绪后把仅含该驱动的内存 FV 交给 PI DXE 调度器。驱动按原始 DEPEX 进入。实验中的 HOB、PI PCD 和板级协议均由来宾固件自身提供。[观察器源码](handoff/observer.c) · [构建与调度](handoff/run.py)

| 观察 | 原始混合 OVMF | 同一 OVMF 加入 SE 平台 PE32 |
| --- | --- | --- |
| 拓扑驱动调度前的目标 HOB | 0 条 | 1 条，有效载荷 912 字节 |
| 调度前查找 `83e72b1e-6842-407c-96c3-6bdee8255034` | `EFI_NOT_FOUND` | `EFI_NOT_FOUND` |
| 实际进入来自指定 FV 的原厂 DXE | 1 次 | 1 次 |
| 该原厂入口执行期间的协议注册通知 | 0 次 | 1 次 |
| 调度后的协议状态 | `EFI_NOT_FOUND`，0 个句柄 | `EFI_SUCCESS`，1 个句柄 |

阳性运行中，原厂入口开始之后收到协议注册通知，随后记录原厂入口结束。协议与 HOB 使用不同存储地址，协议所含 912 字节与调度前、后的 HOB 数据逐字节相同，三份摘要均为上述 `8e397c…a4cb3`。PI `Dispatch` 的状态是整轮调度的返回值。本次记录的注册次数来自协议通知，最终存在性由 `LocateProtocol` 和句柄枚举核对。[两组状态、计数和摘要](results/handoff.json)

## 完整平台冷启动与原生 Setup

本次启动的是 OVMF。完整 SE 固件上平台 PEI 与 FSP-M 有各自的 HOB 列表，首次成功创建的先后仍需同一次 SE 平台冷启动的记录。既有 Q35 直接从原厂 ROM 复位的观测止于原厂 SEC 的 `0xffe1ced2`。此轮到达的原厂组件是平台 PEIM 和第一项板级协议的 DXE。第二项板级协议、可交互 ASUS 菜单和实板启动仍待验证。[原厂复位记录](../native-0603/results/stock-reset.json) · [原厂 PEI 与 FSP-M 卷](../inputs-0603/README.md)

用原厂 CAP 复核了 AMITSE 发布、撤销全局空接口 `SetupEnter` 和 Setup 注册订阅的代码。现有来宾记录尚未观察到该通知在原厂菜单中触发，接口也没有已认证角色、活动页或显示前拒绝权。原生错密、正确放行和离页撤权仍待可交互的 SE 0603 环境，以及与此版 Setup/AMITSE 匹配的角色、活动表单、离页和首次绘制/输入前鉴权接口。已有 5 个 x64 对象编译与密码核心 1,844 项断言已重新通过，覆盖范围为组件和模拟存储。[原厂模块身份与通知](../inputs-0603/module-identity.json) · [浏览器接口范围](../inputs-0603/browser/README.md)

## 离线复现

从本仓库根目录运行，保留 `W890E-SAGE-SE/0603-menu`、`inputs-0603` 和 `native-0603` 三个基线目录。使用本地 Python 3.11+、Zig 0.14.1、上表的 QEMU 及其含 `edk2-i386-code.fd` 和 `edk2-i386-vars.fd` 的 share 目录。混合实验另需本地 Debian bookworm 的 `ovmf 2022.11-6+deb12u2` 包，包 SHA-256 为 `e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e`。下列五个输入环境变量各指向已有文件或目录。脚本接收 SE 原始 CAP 或含原始 CAP 的 ZIP。所有临时输出均在项目的 `.tmp-codex` 下。

```powershell
$repo  = (Get-Location).Path
$pkg   = Join-Path $repo 'W890E-SAGE-SE/ia32-0603'
$cache = Join-Path $repo '.tmp-codex/w890e-replay'
$cap   = $env:W890E_CAP
$qemu  = $env:W890E_QEMU
$share = $env:W890E_OVMF_DIR
$zig   = $env:W890E_ZIG
$deb   = $env:W890E_MIXED_OVMF_DEB
New-Item -ItemType Directory -Force -Path "$cache/tmp" | Out-Null
$env:TEMP = $env:TMP = $env:TMPDIR = "$cache/tmp"
python -B "$pkg/run.py" $cap --qemu $qemu --zig $zig --ovmf-dir $share --work "$cache/ia32" --out "$cache/results"
python -B "$pkg/extent.py" $cap "$cache/results/ia32-results.json" --check "$pkg/results/payload-extents.json"
python -B "$pkg/qa/check_run.py" $cap --qemu $qemu --zig $zig --ovmf-dir $share --work "$cache/qa" --compare "$cache/results/ia32-results.json" --report "$cache/results/qa.json"
python -B "$pkg/handoff/run.py" --root "$repo" --stock $cap --deb $deb --qemu $qemu --zig $zig --work "$cache/handoff" --report "$cache/results/handoff.json"
```

发布文件的逐文件摘要见 [SHA256SUMS.txt](SHA256SUMS.txt)。本次产物为源码、两份 QEMU 用 EFI 观察程序及测量结果。用于实验的 OVMF CODE 是虚拟机输入。本次没有生成可刷写的 SE 候选 CAP。
