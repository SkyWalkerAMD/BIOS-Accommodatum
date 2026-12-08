# Pro WS W790E-SAGE SE 1904 NATIVE12 密码持久化

四个独立 QEMU 进程顺序打开同一份可写 OVMF VARS。每次都从只读启动盘加载 1904 审查镜像内的原 Provider。测试应用通过标准 UEFI 协议查询原 Provider 的冷启动状态，并检查没有 ASUS 浏览器会话时的请求结果。

2026-12-08 实际运行的四次检查分别有 **40、102、42、54 项通过，共 238 项**。四次进程退出码均为 33。第 2 次退出与第 3 次启动使用的 VARS 摘要均为 `c864115efb03ee0872891589ba2d80da789066623a68c00490bced24d7196691`。每轮操作及验证结果见 [客体日志与运行摘要](evidence/result.json)。

密码管理在另一个 UEFI 测试应用中执行。应用编译归档里逐字节核验的 NATIVE12 密码核心、加密实现、键盘界面与熵源，调用标准 OVMF 变量服务，使用与原 Provider 相同的变量名、GUID、属性与记录格式。QMP 向模拟键盘输入一次性示例口令。页面会话和单次错误写入由测试应用提供。下一次冷启动由原二进制独立读回上一轮的持久状态。

| 冷启动 | 交互与读回 |
| --- | --- |
| 1 | 从原始 VARS 模板启动，登记 A、解锁、退出重进后回到锁定状态、用 A 将口令改为 B。 |
| 2 | A 解锁失败。错误旧密码改密和清除均失败。取消改密和取消清除均保持原记录。触发两次独立的 OVMF 写入拒绝后，完整的 128 字节记录保持一致，B 仍可解锁。退出重进后，用 B 认证并确认清除。 |
| 3 | 原 Provider 读回 `READY \| DISABLED`，冷启动没有继承授权。完整的第 3 代清除记录与上次关机前一致。清除状态允许直接进入。提交旧口令 B 后认证位仍为零，使用 B 作为当前凭据进行清除会被拒绝。重新登记 C，生成第 4 代记录并恢复锁定。 |
| 4 | 原 Provider 读回 `READY`。A、B 依次被拒绝，C 解锁，退出重进后再次锁定。 |

错误路径使用现有变量的属性匹配规则。测试适配器分别在改密与清除时为一次写入请求不同属性，OVMF 返回 `EFI_INVALID_PARAMETER`，冻结界面记录 `AP_STORAGE_FAILED`。这项测试覆盖完整拒写及其回读。介质损坏或实际掉电时的写入原子性仍需独立验证。

## 在 Windows 复现

在包含本文件的目录打开 PowerShell。将 `$project` 设为实际非系统盘项目目录，使用 Zig 0.14.1、QEMU 11.1.0 和该包的两份 OVMF 模板。这里给出工程目录内的相对布局。运行器在编译、启动前分别核验源码归档、审查镜像、Provider 及两份模板。

```powershell
$project = (git rev-parse --show-toplevel).Trim()
$board = Join-Path $project 'W790E-SAGE-SE'
$qa = Join-Path $project '.tmp-codex\W790E-SAGE-SE'
$qemu = Join-Path $qa 'tools\qemu'
$zig = Join-Path $qa 'tools\zig-x86_64-windows-0.14.1\zig.exe'
python -B .\run.py --zig $zig --qemu "$qemu\qemu-system-x86_64.exe" `
    --ovmf-code "$qemu\share\edk2-x86_64-code.fd" --ovmf-vars "$qemu\share\edk2-i386-vars.fd" `
    --review-zip "$board\W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip" --scratch "$qa\persistence"
```

Python 3.11 或以上版本即可，无额外 Python 依赖。运行器创建独立的 `run-*` 目录。可公开的结果是 `result.json` 和四份 `boot*.log`。结果中有每次 VARS 前后 SHA-256、每份客体断言日志 SHA-256、审查镜像、原 Provider、冻结源码、测试应用以及只读 FAT 介质的 SHA-256。相邻两次的 VARS 摘要应首尾相接。重新运行会生成新的口令盐及 OVMF 的运行时数据，因此新的 VARS 摘要可能不同。

需要在本地单独核验磁盘内容时，`boot1-after.fd` 至 `boot4-after.fd` 各自保留相应 QEMU 进程退出后的快照。`live-vars.fd` 始终是下一进程实际打开的同一份文件。快照和原始变量存储仅存于本地临时目录。

## 证据范围

历史 82＋87 项来自原先的两次模拟运行。本目录的四轮结果从相同的 OVMF 模板重新开始，起始模板 SHA-256 为 `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e`。本次读取了历史摘要，历史可写 VARS 副本在已迁移的工程中缺失。原生 ASUS Security/Ai Tweaker 页面、真实主板上的 NVRAM、硬件断电和刷写接受状态仍待验收。
