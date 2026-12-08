# ASUS Pro WS W790E-SAGE SE 1904 NATIVE12

**FlashBack 实板测试候选，受理待测。** 这份完整 CAP 包含手动设密、改密和凭当前密码清除。首次使用 Ai Tweaker 时沿用原厂菜单权限。管理入口为原生 Security 页的 **Ai Tweaker 密码**，与原厂 Administrator Password 使用同一权限条件。[下载 PWW790SG.CAP](candidate/PWW790SG.CAP?raw=true) · [一页实板验收卡](board-check.md) · [原有一页验收表 PDF](../native-path-1904/1904-board-acceptance.pdf)

| 项目 | 核对结果 |
| --- | --- |
| 板型、版本、更新入口 | ASUS Pro WS W790E-SAGE SE，1904，板载 USB BIOS FlashBack |
| U 盘根目录文件名 | `PWW790SG.CAP`，已按本板 1904 说明命名 |
| 完整 CAP | 67,112,960 字节，SHA-256 `681044b2aa68e9c7e03669aa77349f1031296d0fe38889a85fb46a46abd1b988` |
| 固件正文 | 67,108,864 字节，SHA-256 `0595d003a54087002c1bee2dcd2c9a4244010b82b392f9d07641b1c8875ff630` |
| 签名 | 沿用原厂 4,096 字节认证头。认证头内的证书签名通过，修改后正文的签名校验失败。 |
| 原厂恢复件 | 本地板线单独的 `recovery-1904/PWW790SG.CAP`。与原档 `Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP` 逐字节一致，两层签名通过，整包 SHA-256 `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3`。 |

华硕在本板 1904 的 USB BIOS FlashBack 发布说明中给出了文件名。板上控制器对本候选的实际受理、完整启动和物理断电保持由实板操作者记录。[华硕 1904 发布说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w790e-sage-se/helpdesk_bios?model2Name=Pro-WS-W790E-SAGE-SE) · [封装与签名复核](qa/capsule-result.json)

## 原生菜单与凭据

- 完整 CAP 的板型和 1904 固件标识与原厂相同。独立解包读回的 Setup、AMITSE、Provider 三个可执行映像均与编译产物逐字节相等。静态 Setup HII 和 AMITSESetupData 菜单资源与原厂相同。独立从原厂重构一次得到相同 CAP。[整包与组件摘要](readback.json) · [独立重建](qa/repro-result.json)
- 测试程序调用本板实际的 Setup HII 安装器，首次发布的 Security 表单 `0x271e` 没有新增动作。随后实际 Provider 在同一 HII 句柄发布设置／改密 `0xffe0` 和清除 `0xffe1`。空白和旧凭据 VARS 分别读出了英语、简中和繁中的未设置、已设置标题。原厂 User Password 保留原位置。[动态菜单](menu-result.json) · [原厂权限与 F10/Esc 路径](qa/oem-result.json)
- 从最终 CAP 提取并启动实际 Provider，客体测试程序在自己的核心实例和独立变量中调用其凭据代码。三个 OVMF 进程的 39 项断言覆盖默认免密、设置 A、拒写保留 A、改 B、重进及虚拟冷启动后拒 A 接受 B、凭 B 清除后再次冷启动免密。宿主独立解析持久化记录并核对 A/B。[实际 Provider 机器码测试](qa/readback-core-result.json)
- 四次独立 QEMU 启动分别通过 218、66、34、42 项检查，共 360 项。测试程序用 QMP 发送键盘输入、持有测试会话，运行来自该构建的 Security 回调分派、导航、密码与存储代码。空白 VARS 和旧记录使用独立副本。普通入口、左右页签、同页免重问、离页再锁、首次输入确认、旧密码错误、确认不一致、Esc 取消和明确拒写分别检查。[键盘、会话与变量结果](qa/lifecycle-result.json) · [原厂否决与历史页](qa/page-dispatch-result.json)
- 旧版启用记录可直接使用原凭据，旧版清除记录继续免密。明确拒写后旧记录逐字节保留。写后读回异常使当前会话进入故障锁定。密码动作写入与普通设置 F10 保存分别记录。[升级](qa/legacy-result.json) · [存储异常](qa/storage-result.json) · [缺失与异常记录](qa/default-result.json) · [状态文字](qa/status-result.json)
- 原厂 BDS 在 QEMU 中进入 Setup，随后 RAPL 单位寄存器 `MSR 0x606` 读为 0，停在原厂 `Setup+0x36ec` 的除零异常。经 ASUS 浏览器实际键盘完成设密和改密、实板离页重锁、F10/Esc、FlashBack 受理、物理断电重启均列入验收卡。原 NATIVE12 的四次冷启 238 项另行保留，附有其对应镜像摘要。[最终 BDS 记录](qa/bds-result.json) · [既有 238 项](../capsule-1904/regression/result.json) · [实板验收卡](board-check.md)

## 本地复现

在完整开发工程的根目录运行。构建读取本板原厂输入归档、已有内部冻结源码、补丁、项目内 Zig 0.14.1、pefile 2024.8.26 和 UEFIExtract NE A75。可在本板旧版冷启回归记录的 VARS 副本上复测升级。仅公开检出也可运行板线的 platform-validation/verify.py 核对交付文件。

```powershell
$pkg = 'local/tracks/W790E-SAGE-SE/optional-password-1904'
$cache1904 = Join-Path $PWD '.tmp-codex/W790E-SAGE-SE'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $cache1904 'tmp'
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
$env:PIP_CACHE_DIR = Join-Path $cache1904 'pip-cache'
$env:UV_CACHE_DIR = Join-Path $cache1904 'uv-cache'
python -B "$pkg/build.py"
python -B "$pkg/qa/capsule_check.py"
python -B "$pkg/qa/run.py"
```

构建默认将候选写入本目录的 `candidate/PWW790SG.CAP`，恢复件写入板线独立的 `recovery-1904/PWW790SG.CAP`。使用已有同名文件时，构建程序核对其完整字节。发布前的检查对照了原厂及输入档中的恢复件，未在修改固件中找到有效预置密码记录、可识别的私钥或新增现场标识。[恢复与脱敏报告](qa/recovery-result.json)
