# 0603 原厂 IA32 PEI 到 x64 DXE 的冷启动交接

在 Q35 TCG 的混合 OVMF 内，0603 平台卷的原厂 IA32 PEIM `c7d9baf4…` 产生了 GUID 为 `7650a0f2-0d91-4b0c-923b-bdcf22d16435` 的 HOB。在同一次启动中，原厂 x64 DXE `fe9af6aa…` 读取它，实际发布了 `83e72b1e-6842-407c-96c3-6bdee8255034`。这项实测覆盖两个原厂组件和 PI 交接。平台设备、PEI/DXE 调度器和其余引导环境由 QEMU 与 OVMF 提供。

| 本次从全新 VARS 启动时的观测 | 对照组 | 加入原厂平台 PEIM |
| --- | --- | --- |
| PEI 的目标创建调用 | 原厂 PEIM 不在固件卷中 | TCG 执行记录匹配原厂入口、目标创建例程、PI `CreateHob` 调用、成功返回路径和随后安装标记 PPI 的调用 |
| 原厂 DXE 加入前 | 目标 HOB 0 项，协议 `EFI_NOT_FOUND` | 目标 HOB 1 项、数据 912 字节，协议 `EFI_NOT_FOUND` |
| 原厂入口内 | BEGIN、END，零次安装通知 | BEGIN → 目标协议安装通知 → END |
| 调度后 | 目标 HOB 0 项，协议仍为 `EFI_NOT_FOUND` | 目标 HOB 1 项，原厂映像驻留，`LocateProtocol` 成功，仅有一个协议句柄 |

阳性启动中，发布前后的 HOB 数据以及位于另一地址的协议实例，逐字节比较的长度均为 912。三次 SHA-256 均为 `8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3`。该值标识此虚拟机观察到的内容。原厂组件、OVMF 双架构核心、观察程序和输入的摘要，以及各次实际 EFI 状态见 [handoff.json](../results/handoff.json)。

## 身份与测量方法

Debian 原始 `ovmf` 包内的 `OVMF_CODE_4M.fd` 包含 IA32 PEI Core（COFF machine `0x14c`）与 x64 DXE Core（`0x8664`）。阳性镜像在 PEI 卷的已擦除空位中新增完整原厂 FFS。重新解压最终镜像，逐项核对原有 FFS、原厂新 FFS 和其余展开内容。两组都从原包同一份初始 VARS 模板冷启动，使用同一只读 EFI 观察程序和同一份仅含原厂 DXE 的 RAM FV。

一次定位用冷启动以 QEMU 的被动译码记录识别原厂 PEIM 的运行地址。随后对照与阳性冷启动各自重新开始，用限定范围的 QEMU TCG 译码和执行记录与原厂 PE32 中经过验证的指令逐项匹配。成功路径的进出调用同时约束辅助函数的多次使用。每个正式进程在退出前完成本机 PEI 跟踪及 x64 观察。

x64 观察程序从当前内存映射界定的 PI HOB 列表走到 END。它先测量 HOB 和协议，再由 `ProcessFirmwareVolume` 接收原厂 DXE 所在的卷，实读 PE32 并核对其 SHA-256，最后调用 PI `Dispatch`。LoadedImage 通知在 `TPL_CALLBACK` 检查设备所属的输入卷和路径中的原厂 FFS GUID，保存映像句柄。PI 入口状态回调以该句柄匹配 BEGIN/END，高 TPL 路径只记录事件。独立的协议安装通知在这两个事件之间触发。`dispatch_status` 是该次 PI 调度服务的返回值。

## 复现

在公开仓库根目录准备原厂 SE 0603 CAP 或 ZIP、QEMU 11.1.0、Zig 0.14.1 以及摘要匹配的 Debian `ovmf` 包。保留同板的 `0603-menu`、`inputs-0603` 和 `native-0603`。在 Windows PowerShell 中将以下输入变量设为各自的本地绝对路径。

```powershell
$env:TMPDIR = (New-Item -Force -ItemType Directory .\.tmp-codex\w890e-ia320603\tmp).FullName
$env:TEMP = $env:TMPDIR
$env:TMP = $env:TMPDIR
python -B .\W890E-SAGE-SE\ia32-0603\handoff\run.py --root . --stock $Stock0603 --deb $DebianOvmf --qemu $QemuExe --zig $ZigExe --report .\.tmp-codex\w890e-ia320603\handoff\replay.json
```

原厂 CAP SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`，Debian 包为 `e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e`。本次执行使用现成的二进制 OVMF、Python 标准库和项目已有的 Zig 编译器。在本地 Codex 工程树中按 `edksetup.*` 和 `OvmfPkgIa32X64.dsc` 检索，没有找到完整 EDK II 构建树。本程序为 QEMU 生成的两份固件卷、运行记录和 VARS 均保存在指定工程的 `.tmp-codex` 临时目录。
