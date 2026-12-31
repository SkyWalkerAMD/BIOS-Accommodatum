# BIOS-Accommodatum

这里按主板保存修改版 BIOS、配套诊断和离线验证文件。文件名中的候选、审查和测试标记对应各版本实际完成的验证。

| 主板 | 文件 | 已完成的验证 |
|---|---|---|
| Pro WS W790-ACE | [1904 Ai Tweaker 独立密码 C06-R1](W790-ACE/W790-ACE-1904-AI-TWEAKER-C06-R1.zip?raw=true) | 固件结构检查和 9 次虚拟机冷启动。包内有原厂 1904 恢复镜像和只读诊断 EFI。此版本的主板 FlashBack、原生菜单与密码设置、修改、清除仍待实机验收。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S31 Sensor Status](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S31-SENSOR-STATUS-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S31.md) | IPMI 页显示传感器保护锁与上次保存的初始化结果，保留 S30 单次重试。295 项离线检查通过，含 45 项状态测试。未实刷。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S30 Sensor Retry](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S30-SENSOR-RETRY-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S30.md) | 新增传感器手动解锁和单次重试，保留 S29 刷新与 Type 38。250 项离线检查通过，含 44 项手动请求测试。未实刷。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S29 Refresh & Sensors](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S29-REFRESH-SENSORS-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S29.md) | 保留 S28 Type 38，针对 Not queried 和 VERSION_ERR 增加菜单恢复、只读等待和诊断。205 项离线检查通过，含 40 项 S28/S29 对照。未实刷。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S28 Linux KCS](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S28-LINUX-KCS-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S28.md) | 基于 S27，新增 SMBIOS Type 38 供 Linux 探测 ASMB10。165 项离线检查通过，另验证了 Linux 6.8 解码。FlashBack、开机及无脚本识别待实测。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S27 Sensors](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S27-SENSORS-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S27.md) | 包含 S26 刷新修正、ASMB10 传感器补登记和 BIOS 温度及转速显示。134 项离线检查通过。报告刷入 S27 的一台机器已通过 [Ubuntu 配套服务](Z790-HERO/linux-ipmi/README.md) 读到主板温度和风扇转速。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S26 BMC Refresh](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S26-BMC-REFRESH-FlashBack-CANDIDATE.zip?raw=true) · [现场验收](Z790-HERO/S26.md) | 针对菜单停在 Not queried 的候选版。100 项离线检查通过，两个驱动已独立提取核对。FlashBack、启动、菜单和传感器实测待完成。 |
| ROG MAXIMUS Z790 HERO | [3107 IPMI RC5 S25 Auto LAN](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S25-AUTO-LAN-FlashBack-CANDIDATE.zip?raw=true) | 原包记录了构建时的离线检查。随后实机确认 BMC 自动选择 LAN 通道和静态 IPv4 地址写入。 |
| ROG MAXIMUS Z790 HERO | [3107 S25 Inventory R8 公开测试镜像](Z790-HERO/Z790-HERO-3107-S25-INVENTORY-R8-PUBLIC-FIXTURE.zip?raw=true) · [本地配对构建工具](Z790-HERO/Z790-HERO-3107-S25-INVENTORY-R8-PAIRING-KIT.zip?raw=true) | 该镜像绑定模拟主机、测试 MAC 和测试证书。6 项网卡选择检查、24 项库存驱动模拟通过。工具包可复现相同的 CAP，或使用自有设备的资料本地构建。真实主机的库存上报需要匹配该主机与 BMC 的配对镜像。 |
| Pro WS W790E-SAGE SE | [1904 NATIVE12 手动设密和改密 PWW790SG.CAP](W790E-SAGE-SE/optional-password-1904/candidate/PWW790SG.CAP?raw=true) · [构建与验证](W790E-SAGE-SE/optional-password-1904/README.md) · [实板验收卡](W790E-SAGE-SE/optional-password-1904/board-check.md) · [历史版本](W790E-SAGE-SE/README.md) | 默认免密，原生 Security 可登记、改密及授权清除。FlashBack 实板测试候选，受理待测。证书签名通过，修改后正文签名失败。 |
| Pro WS W890E-SAGE SE | [0603 工程测试组件](W890E-SAGE-SE/W890E-SAGE-SE-0603-TEST-COMPONENTS.zip?raw=true) | 本次交付包含诊断、密码运行时、只读恢复、管理和 TCG 模拟安装器 5 项组件。完整修改版 BIOS 尚无交付。 |
| Pro WS W890-SAGE | [0603 原厂基线与只读校验器](W890-SAGE/) | 已核对本板 Security 和 Ai Tweaker 的表单与跳转，并验证同版本的 W890E-SAGE SE 镜像会被拒绝。独立密码集成待完成。 |

[三条 Ai Tweaker 密码工程审查（2026-12-08）](docs/ai-tweaker-review-20261208.md)

[下载包 SHA-256 清单](SHA256SUMS.txt)。解包后可使用各包内的清单核对 CAP、EFI 或 ISO。R8 包内另附同一驱动的模拟结果和公开版脱敏复核记录。

固件的 ASUS 签名状态、主板 FlashBack 接受和功能实机验收应分别核对。S25 的实机结果仅对应表中所列版本和操作。
