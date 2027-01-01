# BIOS-Accommodatum

按主板型号查找 ASUS 修改版 BIOS、测试记录和恢复资料。请先核对完整板名，尤其是 `E`、`SE` 等后缀。同名 CAP 和相同的 BIOS 版本号可能对应不同的镜像。

## ROG MAXIMUS Z790 HERO · IPMI

**[下载 3107 IPMI RC5 S31 测试包](Z790-HERO/Z790-HERO-3107-IPMI-RC5-S31-SENSOR-STATUS-FlashBack-CANDIDATE.zip?raw=true)** · [校验值与复核记录](Z790-HERO/README.md) · [菜单与实机验收](Z790-HERO/S31.md) · [历史版本](Z790-HERO/README.md#历史版本)

适用 ASMB10-iKVM 1.3.13，固件会核对完整设备标识。S31 在 **Advanced → IPMI** 显示传感器保护锁和上次保存的初始化结果，保留手动单次重试、菜单刷新和 Linux SMBIOS Type 38。完整包无需逐版刷入。

> [!WARNING]
> S31 是单机测试候选，修改后的载荷没有有效 ASUS 签名。295 项离线检查已复跑，另模拟了 12 次连续启动。FlashBack 受理、原生菜单、传感器实际读数和 Ubuntu 自动识别仍待实机验证。首次测试请保留重试选项为“否”。

## 工作站主板

| 完整型号 | 版本与入口 | 验证进度 |
| --- | --- | --- |
| Pro WS W790-ACE | [1904 Ai Tweaker 独立密码 C06-R1](W790-ACE/W790-ACE-1904-AI-TWEAKER-C06-R1.zip?raw=true) | 结构检查及 9 次虚拟机冷启动。包内含原厂恢复镜像和只读诊断 EFI。FlashBack、菜单和密码操作待实测。 |
| Pro WS W790E-SAGE SE | [1904 NATIVE12 手动设密与改密](W790E-SAGE-SE/optional-password-1904/README.md) · [候选 CAP](W790E-SAGE-SE/optional-password-1904/candidate/PWW790SG.CAP?raw=true) · [验收卡](W790E-SAGE-SE/optional-password-1904/board-check.md) | 未登记时免密。已回读整包，修改后正文签名校验失败，FlashBack 受理待测。另见[历史版本](W790E-SAGE-SE/README.md)。 |
| Pro WS W890E-SAGE SE | [A5709 · 0603 离线审查](W890E-SAGE-SE/opt-in-0603/README.md) · [工程记录](W890E-SAGE-SE/README.md) · [旧组件包](W890E-SAGE-SE/W890E-SAGE-SE-0603-TEST-COMPONENTS.zip?raw=true) | 尚无法取得有效的管理员登录状态，登记、改密和清除会被拒绝。仅供审查。 |
| Pro WS W890-SAGE | [A5710 · 0603 离线审查](W890-SAGE/subpage-0603/README.md) · [工程记录](W890-SAGE/README.md) | 已验证 Security 子页分派，管理员身份和 Ai Tweaker 入口仍待接入。仅供审查。 |

[三条 Ai Tweaker 工程的历史审查记录](docs/ai-tweaker-review-20261208.md)

## 下载与恢复

1. **先核对型号和交付状态。** 仅供审查的 CAP、测试组件和配对样例不要用于刷写。候选镜像也可能被主板拒绝。
2. **分别校验 ZIP 与 CAP。** 在 [SHA-256 清单](SHA256SUMS.txt) 按完整文件名查找下载件，解压后按包内清单或板型说明复核实际镜像。摘要不符时停止使用。
3. **留好恢复资料。** 在维护窗口前备份设置和磁盘加密恢复密钥，将当前可用版、同板原厂恢复镜像与测试版分目录保存。使用 USB BIOS FlashBack 时遵循 [ASUS 操作说明](https://www.asus.com/support/faq/1038568/)，执行期间不要断电或拔盘。
