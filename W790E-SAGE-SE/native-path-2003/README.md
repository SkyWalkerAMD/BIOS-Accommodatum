# ASUS Pro WS W790E-SAGE SE 2003 原生菜单与保存

唯一固件输入是本板原厂 2003 CAP。三次独立 Q35/OVMF 启动均用新建 VARS。三次均通过 UEFI LoadImage 从只读 FAT 载入从 CAP 解出的 Setup、PasswordSupport、AMITSE，各镜像句柄上的 HII 包 GUID 均匹配原厂资源。加载 PE 只代表加载成功。实际执行过入口的原厂驱动是 AMITSE。

## 原固件实际执行

| 启动 | 原厂 AMITSE 的执行结果 | 可复核证据 |
| --- | --- | --- |
| 默认 Q35 | StartImage 进入 PE 入口 `0x6a0`，在构造函数反复读取 `0x508`，未进入浏览器主函数 `0x1134` | TCG 翻译块及主机暂停寄存器。RIP 位于轮询或其 PAUSE 子程序，DX 为 `0x508`，EAX 为 `0xffffffff`，初值低 24 位为 `0xffffff` |
| Q35 计时器对照 | 原厂指令走过轮询，从 `0x8ec` 查找标准 PI PCD，`0x8fd` 调用 Get64，OVMF 报 PCD 命名空间断言 | 原厂调用参数为 `914aebe7-4635-459b-aa1c-11e219b03a10`、token `0xa`。下一条 `0x900` 未出现，OVMF 的真实 PCD 服务记录了 `Service.c(1623): MatchGuid != ((void *) 0)` |
| 同一计时器及本板布局 | 在同一个 Get64 遇到同一断言 | 标准 FV2.ReadSection 已能读取本板 AMITSESetupData 的 1,097,904 字节，CRC32 为 `a409f8dc`。布局加载调用点 `0x124f` 位于断言之后 |

## 测试夹具实际执行

夹具仅在 QEMU TCG 中工作。它通过标准 LoadImage、HandleProtocol 与 LocateProtocol 检查句柄和真实的 DXE 依赖，按原始 DEPEX 约束选择是否执行。Setup 缺 4/10 项，位掩码 `0x234`，PasswordSupport 缺 1/3 项，位掩码 `0x2`。每一位对应的 GUID 见结果文件的 `drivers.*.depex_protocols_in_bit_order`。AMITSE 的 FFS 没有显式 DEPEX。

两个计时器对照在驱动载入后，通过 EFI_PCI_IO_PROTOCOL 查实 QEMU ICH9 LPC 的 BDF 为 `0000:00:1f.0`、PCI 标识为 `8086:2918`，把该虚拟设备 PMBASE 从 `0x600` 调到 `0x500`，读取 `0x508` 验证计数前进。三个环境均使用 PI PCD.GetNextTokenSpace 遍历到 EFI_NOT_FOUND，枚举到的一个命名空间未匹配上述 GUID。布局对照只把原厂同一条数据型 FFS 原字节封装进测试 FV。每次均通过 OVMF 自身的 DXE/UEFI 服务运行。协议布局和 Q35 芯片组行为可对照 [EDK II PI PCD](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/PiPcd.h) 与 [QEMU ICH9 LPC](https://github.com/qemu/qemu/blob/master/hw/isa/lpc_ich9.c)。

## 原厂代码静态核对

以下地址均为 2003 对应 PE 的 RVA。验证器对 CAP 摘要、PE 节地址、指令、RIP 相对目标、协议 GUID、表项及 HII 问题逐项核对。

| 环节 | 原厂 2003 路径 |
| --- | --- |
| 菜单所有者 | Setup 的 `0xc88` 在 `0xe03` 安装 DevicePath 与 HiiConfigAccess，在 `0xe2b` 用同一所属句柄调用 HiiDatabase.NewPackageList。Security 表单为 `0x271e`，Ai Tweaker 的本地引用从 `0x2710` 指向 `0x2714` |
| Security 管理 | ConfigAccess.Callback 为 Setup `0x1588`。952 项固定表中的 `0x28270`、`0x28280` 将 Administrator/User 两个 ACTION `0x271f`、`0x2720` 绑定到 `0x9268`。该处理器查询固件协议并使用 `AMITSESetup`。PASSWORD 项 `0x18`、`0x19` 在此表无记录。原厂 Setup IFR 中也没有独立 Ai Tweaker 改密/清除双动作 `0xffe0`、`0xffe1` |
| F10 | AMITSE 的八项热键表始于 `0x6d150`。扫描码 `0x14` 的表项 `0x6d168` 指向 `0x331a8`，沿 `0x1432c → 0x1435c` 到达逐变量存储区保存循环。Exit 表单另有 Save、Discard 及 reset/exit 四个 REF。两条英文帮助分别把 F10 标为 Save & Exit |
| 变量写入 | AMITSE `0x1494a` 调用 `0x11264`。按描述符，直接写分支在 `0x112e8` 调 RuntimeServices.SetVariable，配置路由分支在 `0x112c7` 进入 `0x1d9d8`、从 `0x1dd08` 调 HiiConfigRouting.RouteConfig。对于由 Setup 所属路由处理的普通 VarStore，Setup.RouteConfig `0x1580 → 0x25bc` 调用 GetVariable、ConfigToBlock，随后在 `0x2840` 调 SetVariable 并返回写入状态。AMITSE 外层一般存储区循环在 `0x1494f` 继续下一项，未检查该次返回值 |

实板仍须验证可见菜单、管理员/用户行为、原生 F10 对成功与失败的反馈和跨断电持久性。2003 原厂没有独立 Ai Tweaker 管理双动作，本测试未运行该功能的改密、清除或回滚。运行环境停在 AMITSE 自有 HII 发布及 Setup 菜单安装之前。

## 复现

本测试使用 ASUS 发布的 Pro WS W790E-SAGE SE 2003 固件。已有原厂文件时，把下例的 `$stock` 指向该 ZIP 或 CAP 即可。[ASUS 本板 BIOS 下载页](https://www.asus.com/supportonly/pro%20ws%20w790e-sage%20se/helpdesk_bios/)

在公开仓库根目录运行 PowerShell，`$case` 指向本 README 所在目录。需要 Python 3.11+、Zig 0.14.1、QEMU x64 及随附 OVMF。将 ASUS 本板原厂 ZIP（或其中的 CAP）放到下述输入位置。测试可引用同仓 `40270c1` 已交付的 `stock-2003/assess.py`、`native-menu/efi.h`。测试读取官方 CAP SHA-256 `a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4`，ZIP 形式同时检验 `d093fb2a045633eb7285a45606ea1548d9250982e266f7480193296ed8231845`。

```powershell
$case = (Get-ChildItem -Path ./W790E-SAGE-SE -Recurse -Filter test_paths.py |
    Where-Object { $_.Directory.Name -eq 'native-path-2003' }).Directory.FullName
$base = Resolve-Path W790E-SAGE-SE/validation-20261208
$work = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE/native-path/stock2003'
$tools = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE/tools'
$stock = Join-Path $PWD 'local/BIOS-build-inputs/vendor-baselines/Pro-WS-W790E-SAGE-SE-ASUS-2003.zip'
$qemu = Join-Path $tools 'qemu'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $work 'tmp'
$env:PIP_CACHE_DIR = Join-Path $work 'pip'
$env:UV_CACHE_DIR = Join-Path $work 'uv'
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
python -B (Join-Path $case 'test_paths.py') --baseline $base --stock $stock --work $work `
  --zig (Join-Path $tools 'zig-x86_64-windows-0.14.1/zig.exe') `
  --qemu (Join-Path $qemu 'qemu-system-x86_64.exe') `
  --ovmf-code (Join-Path $qemu 'share/edk2-x86_64-code.fd') `
  --ovmf-vars (Join-Path $qemu 'share/edk2-i386-vars.fd') --result (Join-Path $work 'result.json')
Get-FileHash (Join-Path $work 'result.json'),(Join-Path $case 'result.json') -Algorithm SHA256
```

每个 `run-*/` 有三份独立 VARS、编译产物、`debug.log`、`cpu.log` 和 `monitor.txt`。发布的 JSON 保留 PE/工具/探针 SHA-256、原始依赖顺序、去掉装载地址的指令观测与断言。监视器所取的轮询指令地址会因暂停时机变化。
