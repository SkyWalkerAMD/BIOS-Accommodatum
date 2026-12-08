# W890-SAGE 0603 原厂 AMITSE 启动对照

两次 QEMU 冷启动均从同一份空白 OVMF VARS 模板开始，通过 PI 分派器提交同一份诊断 FV。卷内的五份原厂 FFS 直接取自本板 0603。AMITSE FFS 内有 PE 和界面名称两个节。OVMF 加载日志、映像基址和来宾指令指针共同证实进入了原厂代码。[启动观测](result.json)

| 来宾配置 | 实际观测 | 正常按键结果 |
|---|---|---|
| Q35 / ICH9 默认 PMBASE 寄存器值 `0x601` | ACPI 计数器在 `0x608` 递增，`0x508` 两次均为 `0xffffffff`。AMITSE 在早期初始化循环等待 `0x508` 的计数，中断标志清零。 | F2 和向下键前后，帧摘要与串口输出均保持相同。 |
| 同一 ICH9 通过标准 PCI Root Bridge I/O 配为 `0x501` | 实测 `0x508` 开始计数，`0x608` 返回 `0xffffffff`。随后日志出现协议 `76c8dfce-9908-4fc2-982f-6c0302dc2f6c` 的安装记录。下一停点在 OVMF 的 PcdDxe。 | 两键前后的采样均在 PcdDxe，仍只显示 OVMF 与测试载体的文本，未见 ASUS Security 或 Ai Tweaker。 |

原厂 AMITSE 的入口 RVA 为 `0x6480`。它先调用早期初始化 `0x64BC`，该路径找不到 GUID HOB `3fca54f6-e1a2-4b20-be76-926b4b48bfaa` 时会使用 `0x508` 做计时。对齐硬件端口后，原厂在同一早期初始化中从 Boot Services 获取 EDK II PCD 协议，对局部 token `0x20` 调用 `Get64`。OVMF 的公开 `GetSize(0x20)` 返回 **4 字节**，原厂调用要求 **8 字节**。日志记录了 `MdeModulePkg/Universal/PCD/Dxe/Service.c` 第 413 行的宽度断言，采样栈含原厂调用的返回位置 `0x7653` 与 `0x69A6`。这些观测发生在后续浏览器初始化 `0x7848` 之前。来宾在载入原厂文件前已由 OVMF 的 `SetupBrowser.efi` 注册 FormBrowser2。[诊断源代码](observe_startup.py)

## 对应的 PCD 输入

原厂 CAP 含两份 PcdPeim。标准 v7 数据库的局部 token 表和全部 DynamicEx 映射给出以下结果。

| PcdPeim 在 CAP 中的位置 | 局部 token 数 | token `0x20` 的宽度 | 对该局部 token 查得的 DynamicEx 映射 |
|---|---:|---:|---|
| `0x03ED6EF8` | 383 | 8 字节 | 338 条映射中没有此项 |
| `0x03B0E310` | 75 | 1 字节 | GUID `9cfc2a92-14aa-45f0-81a6-0fec108d884b` 的 Ex token `0x101021` |

`Get64(0x20)` 属于普通局部 token 调用。兼容环境需要提供该板使用的 8 字节局部 token 及其真实存储语义。另一份数据库中的同号 1 字节 Ex 项服务于另一份配置。正常 PE 入口会执行上述初始化，当前找到的公开 GetEx 映射与 HII SendForm 均未提供进入这段原厂浏览器的替代入口。

本次检查了厂包、本板参数提取工程、研发源码树和离线构建输入的文件目录。厂包提供 CAP、CFG、Renamer 与 ME 更新文件，本板提取工程提供拆包、IFR 和报告。在这些目录内没有发现本板的 AMITSE 平台构建描述、配套 SDK 或已能启动其原生 Setup 的 Q35 镜像。进一步原生验收需要能正常初始化本板 PCD 和板级服务的环境，随后还要实测页面、认证和保存行为。

## 离线复现

在板线目录设置下列变量，指向本板原厂包、Zig 0.14.1、QEMU 11.1.0、配套 OVMF CODE 与空白 VARS 模板。`$work` 指向项目盘的临时目录。

```powershell
python -B native-startup/browser/observe_startup.py --firmware $stock --zig $zig --qemu $qemu --code $code --vars-template $vars --work $work --report "$work/browser.json"
```

独立测试产物是两份未签名 x64 EFI 诊断载体。默认和重映射配置分别编译，载体从读入的原厂文件重建。每次启动都新建临时 pflash，退出后清理。计数器和每次启动的帧摘要会随运行变化，`observed_conditions` 记录可重复比对的条件。生产 BIOS、原厂 Administrator/User 实际认证以及原生 F10 在此次观测中均未进入验收。[来宾 PCI 与计数读取](pm_observer.c) · [两次启动记录和 EFI 摘要](result.json)
