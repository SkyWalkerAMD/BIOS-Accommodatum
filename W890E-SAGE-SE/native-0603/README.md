# ASUS Pro WS W890E-SAGE SE 0603 原厂菜单启动验证

原厂 AMITSE 的代码已在虚拟机中执行。45 秒观察结束时，屏幕仍显示 OVMF 启动信息。原厂 Setup 驱动缺两项板级协议，未进入其入口，原厂 Security 登记、Ai Tweaker 的错密拒绝与正确放行均未到达。此次交付包含可重放的启动探针、原厂接口核对和已有密码组件的回归记录。完整候选 CAP 尚未生成。[运行摘要](results/native-observations.json) · [逐事件记录](results/native-results.json) · [来宾屏幕](results/combined-screen.png)

## 原厂代码实际执行

| 启动路径 | 最后确认的原厂步骤 | 实际状态 |
| --- | --- | --- |
| Q35 直接从原厂 ROM 复位，无 OVMF | 从 `0xfffffff0` 执行到原厂 SEC Core，三次采样均在 `0xffe1ced2`，指令字节与 CAP 一致 | CPU 每次运行到同一条自跳转。此阶段没有 EFI 服务返回值。[复位记录](results/stock-reset.json) |
| OVMF 单独启动原厂板级驱动 `fe9af6aa…` | PI PCD 已存在。FV 设备路径上的 `LoadImage` 成功，随后调用该驱动入口 | `StartImage` 实际返回 `EFI_NOT_FOUND`（`0x800000000000000e`）。标准 HOB 表存在，遍历到表尾，目标 HOB 匹配 0 次。 |
| OVMF 按原始 DEPEX 调度两个板级驱动及 Setup | 第一个原厂驱动产生 PI 启动与返回事件。Setup 能从 FV 加载，镜像上的原厂 HII 资源回读 1,779,284 字节 | 第一项调度返回 `EFI_SUCCESS`。第二项和 Setup 的调度均返回 `EFI_NOT_FOUND`。Setup 自身未被启动，最后一次可读快照的原厂 HII 列表、回调所有者均为 0。 |
| OVMF 调度原厂 AMITSE 及布局 | 在两种驱动组合中分别观察到 AMITSE 的 `INIT_BEGIN`，每次三个间隔采样的指令地址均落在该原厂镜像范围内 | 45 秒内未观察到 `INIT_END` 或本次 `Dispatch` 返回。探针未对原厂浏览器调用 `SendForm`。两次终屏相同，未呈现 ASUS 菜单。 |

这些虚拟机使用原厂 FFS 和原始依赖表达式。PI 的 `Dispatch` 返回值描述整轮调度；表中板级驱动自身的 `EFI_NOT_FOUND` 来自另一次独立的 `StartImage` 测量。AMITSE 的 45 秒是主机观察时限，没有可报告的来宾 EFI_STATUS。[原厂 FFS 和依赖](dependencies/README.md) · [PI DXE Services](https://uefi.org/specs/PI/1.9/V2_Services_DXE_Services.html)

## 原生接口与待验操作

原厂 Setup 的 HII 声明给出根菜单 `0x2710`、Ai Tweaker `0x2713` 和 Security `0x271d`。根菜单到 Ai Tweaker 的引用 `0x0003` 没有回调标志。Main 的 `Access Level` 有 Administrator/User 两条条件文本。现有 0603 资料仍无法给出原厂当前活动页、已验证的平台权限、离页、首次绘制前拒绝导航及受保护输入分派的可调用接口。OVMF HII Database 的表单包更新通知已由上一轮来宾实际接收。原厂浏览器在刷新及普通重绘时的行为还需原生会话验证。[控件与接口出处](interface/README.md)

| 验收操作 | 现有证据 | 原厂 Setup 实测 |
| --- | --- | --- |
| 平台管理员在 Security 登记，普通用户不得登记 | 测试调用方分别提供两种权限，运行实际菜单组件 | 未到达平台身份或 Security |
| 一次错密与一次正确密码，鉴权早于首次绘制和受保护输入 | 宿主 DLL 错密轨迹中的测试绘制和输入分派均为 0。正确轨迹中二者各为 1，均晚于开页检查放行 | 尚无原生输入、拒绝、放行或绘制轨迹 |
| 首次登记前锁定，凭当前密码清除后冷启动免密 | 宿主新进程与 OVMF 独立 VARS 冷启动均验证；清除状态有持久记录 | 未进入 Ai Tweaker |
| 离页重进、HII 包刷新撤权，同页重绘免重复提示 | OVMF 交付真实包更新通知，测试调用方提供当前页、离页和重绘 | 未观察到原厂页面切换或重绘 |
| 原厂 Administrator/User 的登记、更改、清除及取消 | 已核对原厂的四个问题及其转发回归，平台密码处理器在回归中由测试程序提供 | 两种身份均待验 |
| Ai Tweaker 的 F10 保存、冷启动读回和 Esc 放弃 | 原厂可还原设置 `ASUS MultiCore Enhancement`，问题 `0x2c28`，Auto 为 0、Disabled 为 1 | 尚未操作该值。原生可启动后先记录初值，用 F10 存另一值并冷启读回，再试改并按 Esc 放弃、冷启复核，最后还原初值 |

继续原生验证需要能启动本板 0603 PEI 和硅初始化的板级虚拟环境，或来自这种环境、可恢复且已脱敏的测试快照。该环境应自然提供 GUID-extension HOB `7650a0f2-0d91-4b0c-923b-bdcf22d16435`。本轮观察到缺少的两个 Setup 协议为 `83e72b1e-6842-407c-96c3-6bdee8255034` 和 `fd480a76-b134-4ef7-adfe-b0e054639807`。随后还需要适配这版 Setup/AMITSE 的浏览器源码或厂商扩展 ABI，能识别真实会话权限、目标页、离页和包变更，并在绘制与输入分派前拒绝访问。板级协议恢复后仍需实际确认这些接口。验收轨迹只需保留角色、事件顺序、返回状态和计数。

## 保留的菜单组件与服务回归

对 `d1918d4` 的 83 个清单项重新计算 SHA-256 后，独立重建并运行了 5 个 x64 对象、1,844 项密码核心断言、13 个 Management04 发布场景、20 个宿主进程的 393 项断言，以及 5 次 OVMF 冷启动的 182 项检查。冷启动之间核对了 VARS 的连续性，库和 QEMU 测试 EFI 均与基线逐字节相同。覆盖改密后冷启动旧密码拒绝、新密码有效、凭当前密码清除、取消和变量写失败。新宿主轨迹逐事件记录测试调用方的绘制与输入分派。[基线复跑结果](results/baseline-regression.json) · [错密、正确与撤权轨迹](trace/visits.json) · [轨迹复现说明](trace/README.md)

## 最短复现

在项目所在盘的完整 Git 检出中进入本目录，使用 64 位 Windows Python、Zig 0.14.1 和 QEMU x86-64 11.1.0。将 `$stock` 指向 SE 原厂 0603 CAP 或其 ZIP，`$fw` 指向含 `edk2-x86_64-code.fd` 和 `edk2-i386-vars.fd` 的目录。Zig 和 QEMU 可通过 PATH 或 `W890E_ZIG`、`W890E_QEMU` 指定。脚本检查固件输入摘要；编译、VARS 副本和 VM 镜像都在当前项目的 `.tmp-codex` 下。

```powershell
python -B .\run_native.py $stock --ovmf-dir $fw --mode provider-entry
python -B .\run_native.py $stock --ovmf-dir $fw --mode combined
```

第一条复现板级驱动的真实返回，第二条复现带原厂布局、支持驱动、Setup 和 AMITSE 的浏览器启动。默认输出在项目的 `.tmp-codex/w890e-native0603/vm/results`，单模式调用使用同一目录时会更新其中的 JSON。全五次启动、复位测试和基线回归可以分别写入独立目录。

```powershell
$out = Join-Path (git rev-parse --show-toplevel) '.tmp-codex/w890e-native0603/replay'
python -B .\run_native.py $stock --ovmf-dir $fw --out "$out/dxe"
python -B .\summarize_native.py "$out/dxe/native-results.json" --check .\results\native-observations.json
python -B .\probe_reset.py $stock --report "$out/stock-reset.json"
python -B .\interface\inspect_forms.py $stock --check .\interface\stock-interface.json
python -B ..\0603-menu\reproduce.py $stock --ovmf-dir $fw --out "$out/menu"
python -B .\check_regression.py ..\0603-menu "$out/menu" --check .\results\baseline-regression.json
python -B .\trace\replay.py --report "$out/visits.json"
```

原厂 CAP 的 SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。原厂 Setup、AMITSE 和 HII 的摘要记录在接口读回，五个本轮 QEMU 诊断 EFI、运行报告、截图和源码的逐文件 SHA-256 见交付清单。测试在本地离线文件和虚拟机中完成。[接口读回](interface/stock-interface.json) · [SHA-256 清单](SHA256SUMS.txt)
