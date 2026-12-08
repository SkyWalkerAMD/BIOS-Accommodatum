# ASUS Pro WS W890-SAGE 0603 · Ai Tweaker 独立密码

A5710 0603 已构建完整的 Security 子页离线审查 CAP。原厂 Security 保留原有 15 项，并从新增入口进入自有子页。原厂 AMITSE 把一次选题分派给子页 DXE 自行发布的 ConfigAccess。最终 CAP 提取件实际执行到了凭据策略的管理员检查。该版本缺少查询当前 ASUS 登录角色的接口，实际写入为零。原厂 Ai Tweaker 换页前处理也尚未接入独立凭据。当前没有已完成手动设密和改密功能的 FlashBack 候选。[本轮整包、复现与所需接口](subpage-0603/README.md)

上版原生菜单包将 `0x70F2` 作为 Setup 自有 ACTION 测试，原厂 Setup 对新题返回 `EFI_UNSUPPORTED`。本轮通过表单集间 REF3 将处理归属交给子页。两版均保留各自的回读和执行记录。[上版菜单整包](capsule-menu-0603/README.md) · [菜单组件](native-menu-0603/README.md) · [宿主登记的计数对照](security-action/README.md)

本板原厂 0507 和 0603 的 Security 页都只有 Administrator/User 两个可见密码项。对 0603 的回放中，原厂 Setup 在登记 353 项后收到测试输入 `0x70F2`，返回 `EFI_UNSUPPORTED`。旧工程、迁移备份、Git 历史及 Releases 也未找到能为这个 Setup 登记新动作的板级构建目标。目前没有可供 USB BIOS FlashBack 测试的修改版 CAP。[候选来源、排除依据与所缺接口](source-search/README.md) · [原厂签名与恢复包](oem-integration/README.md)

现有 x64 密码库在 OVMF 测试所有者下完成 A 改 B，重开测试会话和另一次冷启动均拒 A、接受 B。原厂 Ai Tweaker 的普通入口和页签截至选页均未读取独立凭据。本轮沿用 40＋4 项库检查、37 组 VM 回归和异板拒绝记录。[原厂回调及两端执行范围](oem-integration/factory-session.md)

已核查本地镜像、保存状态、归档与构建描述。直接从本板原厂 BIOS 区启动 Q35，两次冷启动均停在 SEC 的首次临时内存写后读回检查，POST 为 `D1`。当前输入仍未让本板 PCD 和原厂 DXE 在同一 QEMU 来宾完成协作。[平台清单、原厂复位实测与下一验收事件](platform-inputs/README.md)

原厂菜单启动复查已使 Setup 的九项依赖在 QEMU 中实际满足八项。第一项缺失服务由本板原厂 DXE 注册，第二个 DXE 与 AMITSE 均在读取本地 PCD token `0x20` 时停住。单独以本板 PCD 组件回放时，两个原厂 DXE 均完成注册。Q35 计时器对齐后，F2 与方向键未进入 ASUS Security。原生密码与 F10 待验，原有 VM01 的 37 组回归已从空白变量重新通过。[原厂启动报告、复现命令与诊断产物](native-startup/README.md)

## VM01 测试应用

本次交付包含可交互的 x64 UEFI 虚拟机应用、故障注入测件、构建源码和验收记录。独立口令的登记、改密、清除、重入和 F10 已在 QEMU/OVMF 测试前端实现。ASUS 原生 Setup 的整机集成仍待完成，目前没有本板可刷写的修改版 CAP。

| 产物 | 字节 | SHA-256 |
|---|---:|---|
| [Ai Tweaker VM 应用](artifacts/W890-SAGE-0603-AiTweaker-VM.efi) | 20,480 | `691d10bb30d9997c9c3e09e8de948335849c9a9a986e1e93a7070850e2fedb0f` |
| [写入失败与旧授权回归用 EFI](artifacts/W890-SAGE-0603-QA-WriteFailure.efi) | 22,016 | `f31ff0d45211e03a94d4d01c285cde9fd65c728a421eed24e460b88bb48637a4` |

两份产物均为未签名 PE32+ EFI application，入口要求虚拟机提供指定的 QEMU 测试标记。每次构建从本板原厂 0603 核对 Setup 和 IFR。测试使用随机生成的口令和空白 OVMF 变量模板，公开交付包含源码与脱敏报告。[EFI 校验清单](SHA256SUMS.txt) · [构建记录](results/build.json)

## 原厂入口和证据

原厂 CAP 的 SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`，大小 67,112,960 字节。相同版本、相同大小的 W890E-SAGE SE CAP 已作为负例实测，校验器在板型摘要检查处返回 1。原厂 FlashBack 文件名为 `A5710.CAP`。[原厂来源与摘要](baseline.json) · [两板实测](qa/boards-result.json) · [ASUS 固件页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE)

| 原厂路径 | 来自本板 0603 的结果 |
|---|---|
| Security `0x271D` | 可见的 Administrator/User 问题为 `0x17` / `0x18`，均由 AMITSE 类型 13 密码控件管理，原厂工厂为两者注册回调 RVA `0x230C4`。同名 ACTION `0x271E` / `0x271F` 位于恒真抑制条件内。 |
| Ai Tweaker `0x2713` | Setup 根表单 `0x2710` 的 Q3 经普通 REF 进入，类型 1 回调为 `0x22D2C`。左右页签使用类型 14 和回调 `0x22E64`。IFR 引用图和原生页面目录都给出 27 个相关页面。 |
| F10 | 原生热键扫描码 `0x14` 经过 `0x4B4D8` 到达保存处理程序。14 项原厂 x64 回放核对了控件注册、选页和热键。另有 17 项组合测试，模拟调度者先调用与交付 EFI 同一批目标文件编译的门控，再将允许的事件交给原厂代码。 |

上述 RVA 都相对于本板原厂 AMITSE。独立口令使用单独的 `W890SageAiTweakerCredential` 变量和本板专用 GUID。测试记录包括原厂密码控件注册，以及独立存储与原厂命名空间的隔离。[回调与组合回放](native/README.md) · [受保护表单清单](results/board_profile.json) · [密码核心与变量格式](password/README.md)

## 已验证的行为

- 首次使用时，从 Security 登记 8–64 个可打印 ASCII 字符。每次改密、清除均重新验证当前口令。密码管理操作成功后立即写入 NV 并回读。授权清除保留显式停用状态，冷启动后允许直接进入。
- 虚拟机前端通过普通入口和收藏夹测试入口验证目标表单。离开受保护子树后须重新认证。错误旧密、确认不符、保存出错、损坏记录及另一驻留实例改密都有回归。无法确定存储结果时，当前授权失效。
- 主机回归逐一检查 27 个受保护表单和 4 个公开页面，在三种凭据状态下共执行 93 次访问与编辑权限判定。另一个已授权实例改密后，原实例的下一次导航、编辑和 F10 均撤权、丢弃未提交修改并返回主菜单。[完整表单与旧授权回归](password/stale-ui-results.json)
- 独立验收分别启动 7 个 QEMU 进程，共用一份 OVMF pflash，37 个分组检查通过。5 次使用上表的 VM 应用，2 次使用同源故障测件。QMP 发送真实 F10 扫描码，宿主直接读回变量，核对保存成功、失败及 Esc 丢弃。用于 F10 的字段是一个虚拟机测试字节。每次运行核对启动介质上的实际 EFI 摘要。[七次冷启动报告](qa/vm-result.json) · [测试步骤](qa/README.md)

## 原生集成的待验项

普通引用、左右页签、收藏和历史返回需要在原生浏览器进入目标页前统一鉴权；保存时还需核对仍有权提交的受保护修改。目前组合测试中的调度者承担这些调用。原厂 Administrator/User 的设置、认证、清除及完整 ASUS F10 提交流程仍待在能运行本板原生 Setup 的环境验收。

本次 OVMF 实测满足原厂 Setup DXE 的 9 项启动依赖中的 7 项。进一步将本板两份配套原厂 FFS 交给标准 PI 分派器后，两项缺失协议仍未出现。再加入原厂 AMITSE、Setup 及其页面数据，观察到了 AMITSE 加载，25 秒内未观察到分派返回或可交互的 ASUS Setup。实机刷写和冷启动由板主另行安排。[协议实测](results/native-dispatch.json) · [配套驱动试验](results/stock-services.json) · [原厂浏览器试验](results/stock-browser.json)

## 离线复现

在本板目录下打开 64 位 Windows PowerShell。准备 Python 3.11+、Zig 0.14.1、Unicorn 2.1.4、QEMU x86_64、配套的 OVMF CODE 与空白 VARS，以及两块板各自的 0603 输入。实测工具版本与固件摘要保存在验收记录中。以下变量示例指向提前准备的本地文件。

```powershell
$stock = 'F:/inputs/Pro-WS-W890-SAGE-ASUS-0603.ZIP'
$seCap = 'F:/inputs/Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP'
$zig = 'F:/tools/zig-x86_64-windows-0.14.1/zig.exe'
$qemu = 'F:/tools/qemu/qemu-system-x86_64.exe'
$code = 'F:/tools/qemu/share/edk2-x86_64-code.fd'
$vars = 'F:/tools/qemu/share/edk2-i386-vars.fd'
$work = 'F:/project/BIOS-Accommodatum/.tmp-codex/W890-SAGE/reproduce'
python -B verify_baseline.py $stock
python -B build.py --zig $zig --firmware $stock --work "$work/ui"
python -B reproduce.py --stock-zip $stock --se-cap $seCap --zig $zig --qemu $qemu --code $code --vars-template $vars --work $work
```

若使用离线模块目录，在最后一条命令附加 `--unicorn-dir F:/tools/offline-python-modules`。复现程序分别重建两次并与两份交付 EFI 逐字节比较，随后执行回放和虚拟机验收。新报告保存在指定工作目录；随机口令和盐会使每次的 pflash 摘要不同。[完整复现入口](reproduce.py)
