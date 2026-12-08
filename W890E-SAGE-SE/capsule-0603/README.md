# ASUS Pro WS W890E-SAGE SE 0603 实板测试件审查

**本轮没有可刷写的修改版 CAP。** 缺少原生浏览器接口和本板授权签署流程，当前也没有已完成集成的待签镜像。已从原厂 CAP 复验签名、重建菜单库并运行持久化回归。板线基线为 [76acfe5](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/76acfe538a42a440cadb2db20839a495920f38e4)。

## 更新入口和原厂恢复

本次选择 **USB BIOS FlashBack**。本板英文手册第 13 页给出的名称是 `A5709.CAP`，第 69 页标出了后面板专用 USB 口和按钮。0603 的发布说明指定同一文件名。原厂恢复使用放在 FAT32 U 盘根目录的完整 CAP。手册第 73 页另列 Setup 的 `Tool → Start ASUS EzFlash`。现有型号资料没有给出 FlashBack 控制器对工程镜像的验签策略、受信根或授权封装流程。更新器的现场受理和恢复结果均待实板记录。[ASUS 本板手册](https://dlcdnets.asus.com/pub/ASUS/mb/LGA4710/Pro_WS_W890E-SAGE_SE/E26993_Pro_WS_W890E-SAGE_SE_EM_WEB.pdf) · [0603 发布页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890e-sage-se/helpdesk_bios?model2Name=Pro-WS-W890E-SAGE-SE)

| 原厂恢复文件 | 大小 | SHA-256 |
|---|---:|---|
| `A5709.CAP`，原始名称 `Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP` | 67,112,960 字节 | `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` |

在具有本地板线的工程中，恢复文件单独存放于 `local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP`。该副本已重新打开，完整摘要和两项原厂签名校验均通过。ASUS 官方分发 ZIP 的发布摘要为 `5bad35967954afb2f10123828e3698c1f36b413b21ce127f15778ed424997df8`。[ASUS 原厂 0603 ZIP](https://dlcdnets.asus.com/pub/ASUS/mb/BIOS/Pro-WS-W890E-SAGE-SE-ASUS-0603.ZIP)

## 签名覆盖的实际组件

原厂 CAP 有 4,096 字节头和 64 MiB 载荷。用两个内嵌 RSA-2048 公钥分别验证固件载荷签名和固件公钥证书签名，两者均为 PSS、SHA-256、MGF1-SHA256、8 字节盐。证书签署的消息摘要取自 256 字节固件公钥模数，证书链上级的公钥模数与镜像内 `FWkey` 原始节逐字节相同。[原厂签名读回](stock-signature.json)

固件摘要按布局表顺序覆盖 14 个带签名属性的区域，共 26,075,087 字节，随后覆盖含终止项的 792 字节布局表。包含原厂 Setup 和 AMITSE 的整个 DXE 卷位于 CAP 半开区间 `[0x01841000, 0x01E71000)`。从该卷内的压缩节解出下列模块并验证了各自的 FFS 及 PE。分别在内存中更改压缩数据和布局表的一个字节，两次原厂载荷签名校验均失败。因此修改该卷并沿用原签名会失去此次验证所确认的完整性。[校验源码](verify_stock.py)

| 原厂组件 | PE 的 SHA-256 |
|---|---|
| Setup | `c1cf9d755c2ea043d44f19fdf4009cf8b12b03f85e8939034de19ee18251b72e` |
| AMITSE | `43f80bf738e0b1101431b7319a8a9c0060655e708f22f5b6379620aee862e6fe` |

## 接通完整固件所需的两份材料

本板原厂 Setup 的 FormSet 是 `7b59104a-c00d-4158-87ff-f04d6396a915`，Security 页为 `0x271D`，Ai Tweaker 页为 `0x2713`。[原厂菜单声明](../0603-menu/validation/stock.json)

1. **与上表构建匹配的 ASUS/AMI 集成接口。** 提供相关源码，或提供扩展头、注册样例和编入本板 DXE/Setup 的构建目标。接口须分别给出本次平台登录认证的 Administrator/User 角色及其有效期，以及浏览器当前 HII handle、FormSet、FormId。需要能在目标页首次显示和输入分派前同步拒绝进入，并区分离页、表单刷新和同页重绘。原有 ConfigAccess 回调、F10 和 Esc 继续由原厂浏览器处理。本轮重新核对了原厂两侧模块和 HII。`SetupEnter` 发布的是空接口，Ai Tweaker 的根导航引用 `0x0003` 回调位为零。现有三组本板材料分别有 595、641、593 个源码或构建文件通过清点，未找到可与这版浏览器配对的上述接口或板级构建描述。[原厂通知](../inputs-0603/module-identity.json) · [表单读回](../native-0603/interface/stock-interface.json) · [核查范围](../inputs-0603/browser/local-inventory.json)
2. **本板认可的签署或工程更新流程。** 提供 ASUS 或获授权 OEM 针对 A5709 / 0603 的送签入口、输入格式和适用的 FlashBack 信任链或工程更新规范，或由其返回已完成上述原生集成的签名 CAP 及组件清单。私钥由签署方保管。本地可用的模数和证书能够完成公钥验证，未提供可签发修改件的服务或受信工程配置。取得成品后，可从签名后的完整 CAP 回读实际驱动、菜单提供者和组件摘要，再检查该提供者发布的 Security 动作。

## 本轮验证与实板验收

| 范围 | 结果 |
|---|---|
| 菜单组件 | 以 Zig 0.14.1 重建 117,446 字节的 x64 库，SHA-256 为 `0311af73f74d19a3e7ad1e69b981db8cd7127b7daf109ec3feb2a455ed67a21a`，与基线库相同。[集成用库](../0603-menu/artifacts/W890MenuFlow0603.lib) |
| 密码与持久化 | 1,844 项密码核心断言、5 个 x64 对象编译、20 个独立宿主进程的 393 项检查通过。覆盖首次登记、当前密码校验、更改、主动清除、取消和写入故障。 |
| HII | 13 组发布与回滚用例通过。用上述重建库和原厂 HII 生成的包 SHA-256 为 `a2c19e11b80117898af1de90e0ea8fa8702aeefbfabfda7ce0aea312f1364ac8`。Security 页加入 `0xFFD0/0xFFD1/0xFFD2`，移除新增动作后原 IFR 字节一致，原有四个管理员与用户密码控件保留。 |
| OVMF | 5 次 QEMU 冷启动共 182 项检查通过，核对了连续各次的 VARS 摘要链。覆盖登记、写入前中断、改密后冷启动、写入后读回前中断、清除后冷启动。平台角色与页面事件由夹具提供。[本轮结果](menu-validation.json) |
| 继承的 IA32 证据 | 重新核对 76acfe5 的 19 项清单。既有冷启动中，原厂 IA32 PEIM 创建 912 字节有效载荷的 HOB，原厂 x64 DXE 在同一来宾接收它并发布首项板级协议。本轮沿用该记录。[跨阶段交接](../ia32-0603/handoff/README.md) |

以下顺序用于取得合格修改件后验收。更新器受理、完整 ASUS Setup 的页面顺序、实际 F10/Esc 和掉电持久化均待实板确认。

1. 记录候选 CAP 的 SHA-256、FlashBack 灯态、首次 POST 和 Setup 显示的板型及版本。首次登记前尝试进入 Ai Tweaker，应保持锁定。用平台 User 会话尝试登记，应被拒绝。
2. 用已认证的平台 Administrator 进入 Security，登记独立密码。进入 Ai Tweaker 时先输错，确认未显示设置项、未接收受保护输入。再输正确密码，确认放行。
3. 同页普通重绘应保持授权。按 Esc 离页重进应重新询密。对实际触发表单刷新的事件再测一次，刷新后应重锁。记录触发方式。
4. 在 Security 用错误当前密码尝试改密，再用正确当前密码改密。F10 保存，断电冷启动，确认旧密码拒绝、新密码放行。
5. 先用错密尝试清除，再用当前密码确认清除。F10 保存并断电冷启动，确认保护仍停用。检查原厂 Administrator/User 操作，以及一个可逆普通设置的 Esc 放弃、F10 保存和重启读回。

## 离线复现

在 F 盘公开检出根目录运行下列 PowerShell 命令。`$Stock` 指向原厂 CAP 或含该 CAP 的 ZIP。`$Zig`、`$Qemu` 为 Zig 0.14.1 和 QEMU 11.1.0 的可执行文件，`$Ovmf` 为带 `edk2-x86_64-code.fd` 和 `edk2-i386-vars.fd` 的目录。签名检查使用 64 位 Python 和 `cryptography`，本轮为 50.0.2。组件构建和回归使用既有 `reproduce.py`。下面的输出包括菜单库、测试报告和 QEMU 专用 EFI。

```powershell
$board = '.\W890E-SAGE-SE'
$work = Join-Path (Get-Location) '.tmp-codex\w890e-0603-review'
$env:TMPDIR = (New-Item -Force -ItemType Directory (Join-Path $work 'tmp')).FullName
$env:TEMP = $env:TMPDIR
$env:TMP = $env:TMPDIR
$env:PIP_CACHE_DIR = Join-Path $work 'pip-cache'
$env:UV_CACHE_DIR = Join-Path $work 'uv-cache'
python -B "$board\capsule-0603\verify_stock.py" $Stock --check "$board\capsule-0603\stock-signature.json"
python -B "$board\inputs-0603\match_build.py" $Stock --check "$board\inputs-0603\module-identity.json"
python -B "$board\native-0603\interface\inspect_forms.py" $Stock --check "$board\native-0603\interface\stock-interface.json"
python -B "$board\0603-menu\reproduce.py" $Stock --zig $Zig --qemu $Qemu --ovmf-dir $Ovmf --out "$work\replay"
python -B "$board\native-0603\check_regression.py" "$board\0603-menu" "$work\replay" --check "$board\native-0603\results\baseline-regression.json"
```
