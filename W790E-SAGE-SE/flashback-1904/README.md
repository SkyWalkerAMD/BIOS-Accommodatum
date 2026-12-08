# ASUS Pro WS W790E-SAGE SE · 1904 NATIVE12 · USB BIOS FlashBack

**FlashBack 实板测试候选，受理待测。** 供本板 USB BIOS FlashBack 测试。华硕的本板 1904 发布说明指定文件名为 `PWW790SG.CAP`。候选件保留原封装，固件内容签名校验失败，认证头签名通过。FlashBack 受理、整机启动和管理员的原生菜单操作均待实板记录。[下载候选 CAP](candidate/PWW790SG.CAP?raw=true) · [华硕 1904 发布说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w790e-sage-se/helpdesk_bios?model2Name=Pro-WS-W790E-SAGE-SE)

| 文件 | 大小（字节） | SHA-256 |
| --- | ---: | --- |
| 候选 `flashback-1904/candidate/PWW790SG.CAP` | 67,112,960 | `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02` |
| 候选正文，偏移 `0x1000` 起 | 67,108,864 | `5820ff4c3ea10afc3aea68552477e0c2cb15d420959f0dcef21b9f955e93229b` |
| 本地原厂恢复件 `recovery-1904/PWW790SG.CAP` | 67,112,960 | `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3` |

两个目录相对于本板工作目录。测试用 U 盘根目录放 `candidate` 里的文件。恢复件从本地原厂归档中按准确文件名 `Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP` 取出，单独存放。候选 CAP 与提交 `4797173` 中已公开的 NATIVE12 审查镜像逐字节一致。导出沿用相同的固件与变量初始状态。

## 从候选 CAP 读回的内容

- **封装与板型。** 4,096 字节胶囊头与原厂完全一致，声明长度等于整包长度。两份 CAP 的板名、FlashBack 文件名和 AMI `$FID` 版本记录位置及内容相同。22 个 ROM 区中，仅第 13 区的内容与原厂有别。原厂对照的固件内容和认证头两层签名均通过。[封装、正文与签名读回](readback.json)
- **组件与菜单资源。** 使用本板解析器和 UEFIExtract NE A75 重新解包，Setup、AMITSE、Provider 与 1904 构建记录的长度、SHA-256 相符，Setup HII 和 AMITSESetupData 与原厂相同。[组件 SHA-256](readback.json) · [构建基线](../capsule-1904/build-result.json)
- **改密动作。** 使用本文件重新运行菜单测试。由测试程序触发原厂 Setup 安装 HII，镜像中的 Provider 更新同一 Security 表单 `0x271e`。同一原生 ConfigAccess 上读回 `Ai Tweaker Password`（`0xffe0`）与清除动作（`0xffe1`）。本次运行记录与基线逐字节一致。改密回调在有归属的浏览器会话中调用 `Provider.Manage(0)`。既有回归的四份日志与关机 VARS 均已复核，沿用 40＋102＋42＋54＝238 项。[同句柄运行记录](../platform-1904/evidence/menu-update.json) · [四轮回归](../capsule-1904/regression/result.json)

## 实板验收

由管理员进入原生 **Security → Ai Tweaker Password**，输入当前 A，再输入并确认 B。改密显示 `Done.` 后退出整个 BIOS 并重新进入 Ai Tweaker，记录是否重新上锁、A 是否被拒及 B 是否有效。彻底断电冷启动后重复验证。只记录 A/B 代号和结果。密码动作自身拒写与改密成功后普通设置 F10 保存失败各记一项。[A→B 专项记录表](../capsule-1904/password-change-ab.md) · [一页实板验收表](../native-path-1904/1904-board-acceptance.pdf)

## 本地复现

从含 `local/` 的 F 盘工程根目录运行。脚本使用已有 Python、冻结校验器、cryptography 和本地 UEFIExtract 压缩包，读取原厂与审查镜像，分别导出两个 CAP，再打开最终文件核对。已存在的同名文件须与对应输入逐字节相符。

```powershell
$board = 'local/tracks/W790E-SAGE-SE'
$py = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
& $py -B "$board/flashback-1904/export.py"
```

单独复现表单发布时，使用同一候选文件与项目盘缓存。

```powershell
$cache = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $cache 'tmp'
$env:PIP_CACHE_DIR = Join-Path $cache 'pip-cache'
$env:UV_CACHE_DIR = Join-Path $cache 'uv-cache'
& $py -B "$board/platform-1904/mixed.py" --menu-update --review "$board/flashback-1904/candidate/PWW790SG.CAP" --work "$cache/flashback-1904-check/menu"
```
