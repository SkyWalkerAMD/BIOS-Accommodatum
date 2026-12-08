# ASUS Pro WS W790E-SAGE SE · 1904 NATIVE12

**原始构建记录的状态为 INTERNAL-UNSIGNED。** 同一完整镜像已按本板文件名导出，交付状态为“FlashBack 实板测试候选，受理待测”。[候选 CAP 与两层验签结果](../flashback-1904/README.md) 从原厂 1904 和冻结源码编译、封装的 67,112,960 字节镜像，与基线 `d9b2a1f981331c1825c86e8dde7861cafa2fb940` 的公开审查镜像逐字节一致。固件内容签名失败，认证头签名通过。两个独立密码动作已在同一个原生 Setup HII 句柄上动态读回。[审查镜像 ZIP](../W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip?raw=true) · [构建与签名结果](build-result.json) · [同句柄观测](../platform-1904/evidence/menu-update.json)

## 更新入口与授权

| 入口 | 华硕说明及本次核验 |
| --- | --- |
| USB BIOS FlashBack | 1904 发布说明指定 `PWW790SG.CAP`。官方流程使用对应板型的 BIOS、FAT16/32 单分区 MBR U 盘和指定接口。型号、文件名和介质关系到文件发现。公开资料未说明该板控制器逐项执行哪些验签，也未给出自定义签发者的注册或准入条件。[1904 发布说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w790e-sage-se/helpdesk_bios?model2Name=Pro-WS-W790E-SAGE-SE) · [FlashBack 说明](https://www.asus.com/support/faq/1038568/) |
| ASUS EzFlash Utility | 手册第 3.3 节从 BIOS 的 Tool 菜单启动 EzFlash，再浏览并选择本板厂商文件。该流程没有指定 FlashBack 短文件名。实际接收自定义 CAP 的信任策略仍缺厂商依据。[本板手册第 3-3 页](https://dlcdnets.asus.com/pub/ASUS/mb/LGA4677/Pro_WS_W790E-SAGE_SE/E22125_Pro_WS_W790E_SAGE_SE_UM_V2_WEB.pdf#page=79) |
| BIOS OOB Update | 本板历史发布说明明确列有 IPMI Web UI 的 BIOS OOB 更新。ASMB11 手册要求有效 CAP，并描述挂载虚拟介质后由主机处理。没有取得这条入口接受当前修改镜像的证明。[本板发布说明](https://www.asus.com/supportonly/pro%20ws%20w790e-sage%20se/helpdesk_bios/) · [ASMB11 手册](https://dlcdnets.asus.com/pub/ASUS/E25502_ASMB11-iKVM_UM_V3_WEB.pdf#page=57) |

原厂恢复文件是本地 `local/BIOS-build-inputs/required-build-baselines.zip` 中的 `Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP`，按完整文件名唯一匹配。CAP 的 SHA-256 为 `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3`。华硕网页列出的 `1d01a9a3…6fb9c480` 属于厂商下载包。本板手册另列 CrashFree BIOS 3 为故障恢复入口。[恢复操作见手册第 3-4 页](https://dlcdnets.asus.com/pub/ASUS/mb/LGA4677/Pro_WS_W790E-SAGE_SE/E22125_Pro_WS_W790E_SAGE_SE_UM_V2_WEB.pdf#page=80)

本版 AMI Aptio 签名胶囊 GUID 为 `4a3ca68b-7723-48fb-803d-578cc1fec44d`，含 4,096 字节头和 64 MiB 固件体。构建后重新解析 22 个 ROM 区，只有签名覆盖的第 13 区发生变化。用冻结的 RFC 8017 验证器和 Python cryptography 分别执行两层 RSA-2048/PSS、SHA-256、MGF1-SHA-256、8 字节 salt 验证，两种实现的四项结果一致。[签名摘要与验证结果](build-result.json)

| 输入 | 固件内容签名 | 认证头签名 |
| --- | --- | --- |
| 原厂 1904 CAP | 通过 | 通过 |
| 重建的 NATIVE12 审查镜像 | **失败** | 通过 |

供签发方定位的完整审查件 SHA-256 为 `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02`。64 MiB 正文 SHA-256 为 `5820ff4c3ea10afc3aea68552477e0c2cb15d420959f0dcef21b9f955e93229b`。第 13 区随其他受签区域及 ROM 区表参与计算，重建件的厂商内容签名消息摘要为 `962f33a142762b9e494b6f55d7278dcf1f9d3f3dd116fc857e6454728faab348`。

**最小补件**为华硕或其授权签发方针对上述正文返回的完整 CAP，并注明适用的本板更新入口。另一条可行路径是提供已获授权的签署服务入口、该服务的本板签发配置及入口可接受的证书链或验证策略。私钥由签发方保管。收到回件后需重新核对封装、发布者信任关系、两层签名、实际正文及嵌入组件，再计算最终 CAP 的独立 SHA-256。现有构建输入、工具清单和本板冻结材料中没有可直接调用的授权签署服务或此类回件。

## 同一原生 Security 表单的两次发布

1. 既有完整 BDS 路径实际执行原厂协议通知。Setup 安装自己的 ConfigAccess 后，以 `NEW_PACK` 发布 formset `7b59104a-c00d-4158-87ff-f04d6396a915` 的 Security 表单 `0x271e`，当时两项均为零。两个 CPU 对照均在原厂 Setup 功率换算 `+0x36ec` 停于 #DE，客体读出的 `MSR 0x606` 为零。[既有 BDS 与 RAPL 记录](../platform-1904/README.md)
2. 新用例让原始 FFS 经 PI 调度。夹具在独立环境里用原调用点相同的两个空参数调用 Setup 的菜单安装例程 `+0xc34`。Setup 自己建立 owner、ConfigAccess 和 HII 包。夹具订阅通知，并在 Provider 返回后导出原句柄；所有菜单写入均由从镜像取出的 Provider 执行。[客体代码](../platform-1904/menu_update.inc) · [运行记录](../platform-1904/evidence/menu-update.json)
3. Provider 在启动、LoadedImage 通知、EndOfDxe 及 100 毫秒发现定时器上检查安装条件。它须在 Boot Services 有效期间辨认唯一、摘要匹配的 Setup/AMITSE，确认浏览器空闲，并将唯一匹配包的 owner 解析至 Setup 的 Callback `+0x1a75f8` 和 RouteConfig `+0x1a7aa4`。它分配管理字符串，向同一包调用 `UpdatePackageList`，再导出完整包逐字节核验。客体确认 Provider 已记录安装成功及同一 HII 句柄。
4. `ADD_PACK` 的句柄等于 `NEW_PACK` 的句柄，安装前后为同一原生 ConfigAccess。读回的 Security 末尾新增 30 字节，含两个各 15 字节的回调 ACTION，VarStoreId 均为零。两项标题在十个语言包均可解析，管理文本为英文。原厂 Administrator Password `0x0018`、User Password `0x0019` 和其余 IFR 指令逐字节保留。两项均由真实 Setup.Callback 拒绝会话外的 CHANGING 调用，ActionRequest 清零，凭据变量仍不存在。[同句柄回读及负例](../platform-1904/evidence/menu-update.json)

| 原生动作 | 回调与写入 |
| --- | --- |
| Ai Tweaker Password · `0xffe0` | 在受信的 AMITSE 浏览器会话及应用 TPL 下，CHANGING 调用 Provider.Manage 的登记/更改分支。首次登记输入并确认新口令，已设密时须先验证当前口令。 |
| Clear Ai Tweaker Password · `0xffe1` | 同一回调进入清除分支，验证当前口令并要求显式确认，随后写入已清除记录。 |
| 持久化与普通设置 | 管理动作共享 `AiTweakerPassword1904`，GUID 为 `750e9d9d-f2d8-4e14-9b53-8923a7190461`。调用原始 `SetVariable` 写 128 字节、属性 `0x3`，再用 `GetVariable` 读回比对。CHANGED 在受信会话内返回完成。F10 沿用 AMITSE 的普通设置保存路径。最终审查镜像重新执行静态绑定检查后与既有报告相同。[回调与变量写入点](../native-path-1904/evidence/bindings.json) |

新用例在确认同句柄更新和回调拒绝后结束。管理员身份在原厂 UI 中的登记、原厂 User 身份下的可见性与权限、图形页面按键、普通设置 F10/Esc 及完整开机留给实板。就既有验收表而言，“退出重锁”指结束整个 BIOS 会话后重新进入；单纯切换页签属于另一种操作。

## 四次冷启动与实板验收

管理员从原生 Security 将 A 改为 B 的代码核对、已执行用例及逐步实板记录见[改密专项验收表](password-change-ab.md)。

本次重新启动四个独立 QEMU 进程，沿用同一份 OVMF VARS。每次都加载来自完整审查镜像的 Provider。密码输入、授权旧密、更改、清除、取消和重进由链接冻结 NATIVE12 源码的测试程序执行，实际读写使用 OVMF 的变量服务。[四轮 238 项](regression/result.json) · [四个关机快照读回](regression/vars.json)

| 冷启动 | 通过项 | 客体动作与关机状态 |
| --- | ---: | --- |
| 1 | 40 | 登记 A、授权改 B，启用第 2 代。 |
| 2 | 102 | 拒绝旧 A，验证错密、取消及两条写失败路径，B 仍有效；授权清除后为第 3 代。 |
| 3 | 42 | 冷启动读回已清除状态，重新登记 C，启用第 4 代。 |
| 4 | 54 | A、B 均被拒，C 可通过；有效记录与第 3 次关机后逐字节相同。 |

**密码动作自身拒写**的改密和清除均已测。测试适配器对已存在的变量请求属性变更，OVMF 返回 EFI_INVALID_PARAMETER，原记录逐字节保留。**密码写入成功后普通设置 F10 保存失败**的原生场景仍待实板记录。按既有一页表分别填写动作返回值、F10 提示、普通设置值以及彻底断电后实际接受的口令代号。实测时填写实际使用的 CAP 整包 SHA-256。[一页实板验收表 PDF](../native-path-1904/1904-board-acceptance.pdf)

## 本地复现

从含 `local/` 的项目根目录运行。使用 Python 3.11+、cryptography、pefile 2024.8.26、Zig 0.14.1 与本地 UEFIExtract NE A75 ZIP。冻结源码/证据归档的 SHA-256 是 `6d1fb355d638387f5117d722e2c7af956d500239160b149c36d3f9bc3707db11`。工程内的构建脚本只重定位冻结配方的路径，原厂 CAP 唯一选档并验哈希后才开始编译。最后才打开公开审查包作逐字节对照。

```powershell
$board = 'local/tracks/W790E-SAGE-SE'
$py = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
$cache = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $cache 'tmp'
$env:UV_CACHE_DIR = Join-Path $cache 'uv-cache'
$env:PIP_CACHE_DIR = Join-Path $cache 'pip-cache'
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
& $py -B "$board/capsule-1904/rebuild.py"
& $py -B "$board/platform-1904/mixed.py" --menu-update --review "$cache/cap1904-build/output/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.review.bin" --work "$cache/cap1904-menu"
& $py -B "$board/persistence/run.py" --zig "$cache/tools/zig-x86_64-windows-0.14.1/zig.exe" --qemu "$cache/tools/qemu/qemu-system-x86_64.exe" --ovmf-code "$cache/tools/qemu/share/edk2-x86_64-code.fd" --ovmf-vars "$cache/tools/qemu/share/edk2-i386-vars.fd" --review-zip 'W790E-SAGE-SE/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip' --scratch "$cache/cap1904-regression"
```

从独立公开检出运行时，将 `$board` 指向检出中的 `W790E-SAGE-SE` 目录；公开布局的持久化运行器在 `$board/validation-20261208/persistence/run.py`。构建默认产物位于 `.tmp-codex/W790E-SAGE-SE/cap1904-build/output/`。可通过 `--source`、`--stock`、`--zig`、`--pydeps`、`--extractor-zip` 指向经过核验的本地依赖。`--menu-update` 使用既有 Debian OVMF 包。变量校验使用 `verify_ovmf_vars.py --template <原始 VARS> --run <本次四次启动目录>`。[构建结果与组件校验值](build-result.json)
