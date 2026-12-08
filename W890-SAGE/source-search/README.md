# A5710 0603 原生 Security 动作的旧工程与构建接口排查

截至 2026-12-08，在已查材料中找到本板原厂 0507、0603 和独立密码库，尚未找到能在 A5710 原生 BIOS 登记独立密码的旧版，也没有找到能给原厂 Security 所有者登记 `0x70F2` 的板级构建目标。第一个验收点仍停在**可见菜单项及其启动注册**。本目录交付来源核对工具和结果，本轮没有导出 `A5710.CAP`。[起点提交](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/7bcbe0b82ced0732c13f7a891b0fe957a9ab8b26) · [排查记录](search.json)

## 最接近的候选

| 材料 | 如何识别与排除 |
|---|---|
| 华硕本板支持页的 0507 和 0603 | 核对原厂 ZIP 摘要，从 CAP 读出 `$FID A5710` 和版本。两包的签发方签名与固件内容签名均通过。两份 `CFG` 各 205 字节，仅列 CAP、ME、改名程序、CFG 和 ZIP 的文件名。0507 的 CAP SHA-256 为 `15fff3a05bfd00c24c545c6c5f2d5c99cb5b64c048339ec8012d504f6ed7c924`。[华硕固件页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [两包逐项读回](factory-comparison.json) |
| 参数工程 `work/asus-pro-ws-w890-sage/unpacked/image.cap.dump` | 六个带 A5710 标识的导出文件都按完整文件比对过。两个 64 MiB SPI 副本与原厂 0603 的 CAP 从 `0x1000` 开始一致，48 MiB BIOS 区从 `0x1001000` 开始一致，另三个文件与解压后的原厂固件卷或其连续区间一致。[五种不同内容的长度、偏移和 SHA-256](provenance.json) |
| 旧研发工程的 `W890_SAGE_0603` 探针 | 将 `profiles.h` 中 Setup、AMITSE 的代码段 CRC32、RVA、长度、入口和映像大小逐字段与两板原件比对。两组均完全匹配 **A5709**。仅 Setup 的代码段长度就分别为 A5709 的 174,073 字节和 A5710 的 176,339 字节。[旧工程头文件](https://github.com/SkyWalkerAMD/BIOS/blob/fa406563c0691ab7157916f6c448d8871d846211/shared/analysis/aitweaker_lock/probe_p3_kvm/source/profiles.h) · [两板模块实测](provenance.json) |
| 旧研发仓库迁移 Release | 下载并检查全部九个附件。逐个读取五份固件包内六个镜像的 `$FID`，唯一 W890 镜像为 A5709 0603。通用组件包内有 2,465 个源码成员，11 个清单组件逐个通过摘要校验，W890 组件归属 W890E-SAGE-SE。W790-ACE 的候选镜像为 A5336 1904；其 `manage_password` 使用自己提供的会话和表单句柄，不能为 A5710 的原厂 Setup 登记题号。[迁移 Release](https://github.com/SkyWalkerAMD/BIOS/releases/tag/local-bios-progress-20261115) · [六个镜像及组件归属](provenance.json) · [W790-ACE 源码对照](../oem-integration/password-change.md) |

## 新查过的位置

沿用前轮八个输入目录的 35,931 个普通文件、33,408 个归档成员。此次按 `F:/OpenAI/Codex` 的实存目录扩查，枚举时共 465,737 个普通文件。筛出 240 个独立文件作为镜像候选，按内部 `$FID` 和版本检索，七个命中是一个完整原厂 0603 和上述六个导出文件。此计数不含本轮从华硕新下载的 0507。[原八目录](../platform-inputs/archive-inventory.json) · [本次范围和计数](search.json)

| 位置（相对 `F:/OpenAI/Codex`） | 复查内容及结果 |
|---|---|
| `project/BIOS-Accommodatum` 各板工作区、`project/BIOS-Parametrorum-Praedefinitorum`、`project/octool`、`project/octool-graph`、`project/octool-windows`、`2026-12-07` | 检查镜像、构建描述、源码与配置。参数工程的本板 `builds/README.md` 记录交付约定。`octool-graph` 的迁移包 `earlier-simulator-draft.zip` 是 Rust 模拟器工程。归档首轮按内容核查 484 个外层、286 个嵌套容器，另查 347 个上游工具包目录。补查了 zstd、带前缀的 ZIP 及 initrd 等候选。 |
| `project/PRIVATE-local-materials` 的 `original-layout`、`objects` 和 `unmapped-release-source.bundle` | 迁移索引含 379 条引用、163 种对象，最大的对象为 635,336 字节。按原名找到的五条 W890 引用属证书对照或 HPM 配置。另从独立 Git bundle 读取 `release-source` 的提交 `6b7bcf1` 和 215 个历史路径，内容属于监控、工作负载与部署工程。 |
| `conversation/attachments`、`conversation/archived_sessions`、`conversation/sessions`、`conversation/migration-20261205-706ead11` 的 `initial-snapshot` 与 `incoming` | 对起点提交之前的历史记录提取文件名和来源线索，按内容去重有 978 份输入，含 17 份不同的 zstd 记录流。沿 `A5710.CAP`、`image.cap` 和旧 ZIP 等线索回查，能定位到的本板镜像均已归入上表。 |
| 独立 Git 检出、本地研发库、迁移裸库，以及三个 GitHub 仓库 | 检查 17 处有效检出或裸库（含副本和关联工作树）的引用、reflog、历史路径和对象库，按对象 ID 去重读取 4,900 个候选 blob。公开交付库在起点有 21 个可达提交，其中 7 个曾改动本板，只有 `main`，无标签或 Releases。旧研发库的一次 Release 见上表，参数库也无标签或 Releases。[搜索时的引用与提交](search.json) |

普通 Rocky/Ubuntu 虚拟机的来宾文件系统未挂载，上游工具包按目录名筛查；十个损坏的 Go 归档测试样本另查了原始板型标识。指定的旧 Claude 档案目录在本机缺失，OpenViking 本地服务拒绝连接。上述定位结果来自当前可读的文件、Git 对象及发布附件。公开记录只保留与板型有关的统计和公开输入指纹。

## `0x70F2` 停在哪里

1. **发布与注册。** 从 0507、0603 的 CAP 分别解出 Setup、AMITSE、AMITSESetupData，交叉核对 IFR 与浏览器目录。两个版本的 Security `0x271D` 都有 15 个控件，有题号的只有可见的 `0x17/0x18` 和恒真抑制的 `0x271E/0x271F`。每个表单包有 6 个 GUID 扩展操作码，Security 表单内为 0，未找到可供标准 Tiano 动态表单更新使用的现成标签。这个检查只覆盖这种标签机制。[两版菜单与代码读回](factory-comparison.json) · [Tiano HII 标签定义](https://github.com/tianocore/edk2/blob/master/MdeModulePkg/Include/Guid/MdeModuleHii.h)
2. **选题与分派。** 重新执行 0603 原厂 x64 回放。Setup 发布 HII，并在同一驱动句柄上安装 ConfigAccess。发布后的原厂初始化器向逐题链累计登记 33、327、353 项；AMITSE 负责发起选题，按 HII 句柄将 `CHANGING` 交给所有者 Setup。原厂对照题 `0x2759` 能到达已登记处理函数。将独立审查表单的 `0x70F2` 作为测试输入时，Setup 的 871 个编译期条目和 353 个已登记条目均无此题，返回 `EFI_UNSUPPORTED`，调用 `w890_security_action` 的次数为 0。此次回放报告与起点逐字节相同，SHA-256 为 `e67b27069a0b66f1d4ace38599785d49e730dbd8ed34fd9431bfe094c40e8f6c`。[原厂选题、正对照与返回值](../oem-integration/results/factory-session.json)
3. **改密与重入。** `test_owner.c` 仍发起动作并提供角色、可取消的输入及测试导航。其路径中确认 B 后即写入 `W890SageAiTweakerCredential` 并读回，无需 F10。错误 A、两次 B 不一致、中途取消、明确拒写都保留 A；重开测试会话和独立 OVMF 冷启动后拒 A、接受 B。原厂普通 Q3 和页签均到达 `0x2713`，截至选页写入，均未调用 EFI 变量服务。原厂登录角色、三个独立密码提示、两种进页实际使用 B 及整板断电仍待验证。沿用 40＋4 项库检查、37 组 VM 回归和异板拒绝记录，本轮另用 0603 的 A5709 ZIP 验证新比较工具在板型检查处以 1 退出。[改密与入口回放](../oem-integration/factory-session.md) · [库测试](../oem-integration/results/owner.json) · [VM 与异板结果](../oem-integration/results/vm01.json)

**能推进下一步的一份材料**是 **A5710 0603 原厂 Setup 驱动（FFS `899407d7-99fe-43d8-9a21-79ec328cac21`）的可构建 Security 扩展目标**，含该目标引用的接口声明及生成规则。它需能把一个可见 ACTION 编入原厂 `0x271D` 的 HII 和 AMITSE 页面目录，并由该 Setup 在启动时登记“题号 → `CHANGING` 处理函数”。有这个目标即可自行编写无副作用函数，回读菜单及注册代码，验证一次选题只调用一次。现有 `Security.vfrinc`、库和独立审查 HII 可以作为输入。原包中没有给出这份 OEM 工程文件的文件名。FlashBack 实板受理和断电验收尚未发生，原厂 0603 恢复 ZIP 单独保存在板线 `baseline` 目录。[现有集成源与权限接口](../oem-integration/policy.h) · [原厂恢复件摘要](../baseline.json)

## 复核命令

以下示例在 F 盘工程根目录的 PowerShell 执行，使用 Python 3.11+ 及板线原有 `pefile`、`cryptography` 和回放依赖。纯公开检出将 `$board` 改为该检出的 `W890-SAGE`。将华硕原厂 0507 ZIP 和旧 Release 全部九个原名附件分别放入 `$old` 和 `$legacy` 指定位置；`$dump` 用于逐字节重现六个导出文件的比对。[0507 原厂 ZIP](https://dlcdnets.asus.com/pub/ASUS/mb/BIOS/Pro-WS-W890-SAGE-ASUS-0507.ZIP) · [旧 Release 附件](https://github.com/SkyWalkerAMD/BIOS/releases/tag/local-bios-progress-20261115) · [原厂回放环境](../oem-integration/README.md#复现)

```powershell
$repo = (Get-Location).Path
$board = Join-Path $repo 'local/tracks/W890-SAGE'
$work = Join-Path $repo '.tmp-codex/W890-SAGE/source-reproduce'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $work 'tmp'
$null = New-Item -ItemType Directory -Force $env:TEMP
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PIP_CACHE_DIR = Join-Path $work 'pip-cache'
$env:UV_CACHE_DIR = Join-Path $work 'uv-cache'
$stock = Join-Path $board 'baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP'
$old = Join-Path $work 'Pro-WS-W890-SAGE-ASUS-0507.ZIP'
$legacy = Join-Path $work 'legacy-release'
$param = Join-Path (Split-Path $repo) 'BIOS-Parametrorum-Praedefinitorum'
$se = Join-Path $param 'bios_raw/asus-pro-ws-w890e-sage-se/Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP'
$probe = Join-Path $repo 'local/BIOS/shared/analysis/aitweaker_lock/probe_p3_kvm/source/profiles.h'
$dump = Join-Path $param 'work/asus-pro-ws-w890-sage/unpacked/image.cap.dump'
python -B "$board/source-search/compare_factory.py" $old $stock --report "$work/factory-comparison.json"
python -B "$board/source-search/check_provenance.py" --stock $stock --se-cap $se --probe-header $probe --legacy-release $legacy --dump $dump --report "$work/provenance.json"
python -B "$board/oem-integration/check_factory_session.py" --stock $stock --review-package "$board/oem-integration/W890-SAGE-0603-Security-review.hii" --report "$work/factory-session.json"
Get-FileHash -Algorithm SHA256 "$work/factory-comparison.json", "$work/provenance.json", "$work/factory-session.json"
```

前两份 JSON 的预期摘要见本目录清单，第三份见上文的回放摘要。`search.json` 是本机存量和当时远端引用的快照。[本目录 SHA-256](SHA256SUMS.txt)
