# ASUS Pro WS W790E-SAGE SE · Ai Tweaker 独立密码验证

2026-12-08。1904 NATIVE12 的授权清除经第三次独立冷启动确认，重新设置的密码经第四次冷启动确认。完整固件继续使用同一份内部未签名审查镜像。本次新增了可运行的验证夹具、日志及 2003 原厂移植评估。

## 1904 NATIVE12

| 证据 | 已验证的行为 |
| --- | --- |
| 历史两次 OVMF，82＋87 项 | 已重新计算归档日志摘要和 PASS 条数，核对两次启动之间的 VARS 摘要。历史测试中，改密后的旧密码被拒绝，新密码有效，第二次启动内完成认证清除。迁移归档未保留该次运行的 VARS 文件。[历史记录](history-1904.json) |
| 本轮四次独立 QEMU，40＋102＋42＋54＝238 项 | 从同一 SHA-256 的空白模板重建链条。第一次登记 A 并改为 B。第二次拒绝 A，核对错误旧密码、取消、拒写均保留原记录，再用 B 认证清除。第三次从原文件读回清除状态，旧 B 无法产生认证授权，随后重新登记 C。第四次拒绝 A、B 并接受 C，退出重进恢复锁定。[操作、日志与摘要](persistence/README.md) |
| 关机后的变量文件独立回读 | 第一次关机为启用记录，第 2 代。第二次关机为清除记录，第 3 代，活动记录的凭据字段全零。第三及第四次关机均为第 4 代启用记录，两份活动记录逐字节相同。第二次关机与第三次开机的整份 VARS SHA-256 均为 `c864115efb03ee0872891589ba2d80da789066623a68c00490bced24d7196691`。[快照校验](ovmf-vars-result.json) |
| 冻结存储适配器，6 个宿主机用例 | `read_record`、`persist_record` 两个函数逐字节取自冻结 `services.c`。内存服务模拟了正常写入、明确拒写、返回错误却已写入、返回成功却未写入、写后读回失败、写前读数不一致。明确拒写保留旧凭据，旧密码可再次认证。遇到相互矛盾的状态，适配器进入故障状态并撤销当前会话。[六种结果](storage/result.json) |

每次启动都从审查镜像提取并加载同一份 Provider 二进制，通过标准 UEFI 协议检查冷启动状态和未持有原生会话的请求。第 3 次启动返回 `READY | DISABLED`，无会话持有者或授权。已清除策略允许进入页面，旧密码在该状态下不产生已认证标志。正向的密码交互由单独的测试应用执行，使用冻结密码核心、密码学实现和键盘 UI，通过真实 OVMF 变量服务保存记录。客体断言、固件状态和关机后磁盘回读可交叉核验。[客体结果](persistence/evidence/result.json) · [磁盘校验器](verify_ovmf_vars.py)

### ASUS 原生菜单

Security `0x271E` 和 Ai Tweaker `0x2714` 同属一个 Setup formset。原来的 Administrator、User `PASSWORD` 仍为 `0x0018`、`0x0019`，它们对应的原生 `ACTION` 为 `0x271F`、`0x2720`。原厂和审查镜像的完整 Setup HII 资源逐字节一致。候选镜像的 `RouteConfig`、`Callback` 指向该版防护入口。Ai Tweaker 的本地静态跳转涵盖 26 个表单、1,986 条问题操作码。28 项策略表另含 My Favorites 和 ASUS User Profile 两个表单。[原生绑定读回](native-menu/result.json)

本轮在 OVMF 的 HII Database 和 String 服务中通过 **51 项**检查。在独立测试句柄注册原生 IFR 和 10 个字符串包，使用冻结的表单变换加入设置或更改 `0xFFE0`、清除 `0xFFE1` 两个回调动作。回读确认 Security 仅增加 30 字节，原生问题仍在，四条英文管理文本在 10 个语言包中均可解析。测试还验证了重复插入拒绝、恢复后的字节一致性和原 Provider 对独立句柄的授权拒绝。[复现说明和日志](native-menu/README.md)

### 完整镜像和测试组件

| 文件内容 | SHA-256 |
| --- | --- |
| 1904 原厂 CAP | `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3` |
| 1904 NATIVE12 完整审查镜像，67,112,960 字节 | `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02` |
| NATIVE12 审查镜像 ZIP | `79bd7108f527288c7033206c46755c25e76ae46ff85ea3042f16f757e5542857` |
| 审查镜像中实际回读的 Provider PE32，38,912 字节 | `d71f2891d25f52ddf19a7b8b86222b3d7df498ebdbc8c8c05fe7cafa0f49a305` |
| 四次冷启动使用的测试 EFI | `188390073060d44fe292f73381411dfb1b03559b4deb5c83ee8f7ed6c42e9a06` |
| 菜单验证使用的测试 EFI | `12988e1b0040986cc044cbbfc1e0cedb1a989085abca59207d3b2b522ecf019f` |

进场校验确认 1904 原厂与 NATIVE12 在两个申报区域之外的字节相同。NATIVE13 的 RAMTEST09 EFI、NOFLASH ISO 和 Provider15 已按各自摘要核对，继续作为测试组件归档。[进场校验和三个组件 SHA-256](intake-20261208.json)

## 2003 原厂移植评估

使用 SE 自身的原厂 2003 CAP，SHA-256 为 `a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4`。与本板原厂 1904 对照，Setup 表单包完全相同，四种相关 VarStore 的 GUID、ID、大小一致，`PasswordSupport` PE 相同。`Setup` 和 `AMITSE` 的 PE 与 `.text` 均已变化。从 2003 本身确认了两项管理 ID 可用、HII/变量服务依赖和 DXE 固件卷布局。原生回调、会话和保存路径仍须按 2003 建立绑定并验证集成。当前交付阶段是原厂静态评估，尚无 2003 改密整镜像或该版本的运行时密码测试。[2003 分析与输入](stock-2003/README.md) · [机器可读评估](stock-2003/assessment.json)

## 待实机验收

1904 完整审查镜像仍待 ASUS FlashBack 接受、上电启动和真实 NVRAM 断电保持验证。原生 Security 自动安装、AMI 浏览器的两项回调、Ai Tweaker 各入口、保存及退出重进均须在 Pro WS W790E-SAGE SE 上确认。此次所有执行均使用本地文件、宿主内存服务或 QEMU。

## 在独立检出中复现

已从独立发布检出完整复跑。两轮的密码测试 EFI、只读启动盘及四份客体断言日志均逐字节一致，HII、存储适配器及 2003 评估也得到相同的结果文件。复跑独立产生的 VARS 同样通过关机回读。[独立复跑摘要](release-replay.json)

环境为 Windows x64、Python 3.11 或以上、Zig 0.14.1 和 QEMU 11.1.0。取得本板 1904、2003 两个原厂包，以及 `zig-x86_64-windows-0.14.1.zip` 和 `qemu-w64-setup-20260811.exe`。将四个文件放入项目的 `.tmp-codex/W790E-SAGE-SE/inputs/`。Zig ZIP 的 SHA-256 为 `554f5378228923ffd558eac35e21af020c73789d87afeabf4bfd16f2e6feed2c`，QEMU 安装包为 `f98a8aeb5f7faea9765b6dee28316c266cd179d80354a2fed8e50176f9a2e59f`。[ASUS 本板原厂下载](https://www.asus.com/supportonly/pro%20ws%20w790e-sage%20se/helpdesk_bios/) · [Zig 发行索引](https://ziglang.org/download/index.json) · [QEMU Windows 2026 归档](https://qemu.weilnetz.de/w64/2026/)

首次准备工具时，在 F 盘仓库根目录运行以下 PowerShell 命令。`7z` 为本地 7-Zip 命令行程序。

```powershell
$qa = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE'
$inputs = Join-Path $qa 'inputs'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $qa 'tmp'
New-Item -Force -ItemType Directory $env:TEMP | Out-Null
7z x -y "-o$qa/tools" "$inputs/zig-x86_64-windows-0.14.1.zip"
7z x -y "-o$qa/tools/qemu" "$inputs/qemu-w64-setup-20260811.exe" '*.dll' 'qemu-system-x86_64.exe' 'share/*'
```

两个 `--stock` 参数也接受原厂 CAP。以下命令会在 `.tmp-codex/W790E-SAGE-SE/reproductions/replay-*` 下生成新的独立结果，包括四次关机快照、各轮摘要、HII 结果和存储适配器结果。随机盐及 OVMF 自身的运行数据会改变整份 VARS 的摘要，应在同一轮内核对相邻进程的交接。磁盘校验依据 EDK II 的变量头和活动记录状态，仅读取测试快照。[EDK II 变量存储格式](https://github.com/tianocore/edk2/blob/master/MdeModulePkg/Include/Guid/VariableFormat.h)

```powershell
python -B W790E-SAGE-SE/validation-20261208/reproduce.py `
  --stock-1904 "$inputs/Pro-WS-W790E-SAGE-SE-ASUS-1904.zip" `
  --stock-2003 "$inputs/Pro-WS-W790E-SAGE-SE-ASUS-2003.zip"
```
