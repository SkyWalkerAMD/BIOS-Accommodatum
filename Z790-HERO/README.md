# ROG MAXIMUS Z790 HERO · 3107 IPMI RC5

**[下载 S31 完整测试包](Z790-HERO-3107-IPMI-RC5-S31-SENSOR-STATUS-FlashBack-CANDIDATE.zip?raw=true)** · [菜单说明与验收步骤](S31.md) · [Linux 识别检查](S28.md) · [其他主板](../README.md)

适用 **ROG MAXIMUS Z790 HERO** 和完整设备标识匹配的 **ASMB10-iKVM 1.3.13**。S31 包含 S28 至 S30 的功能，可直接从 S27 测试。系统仍显示 BIOS 3107，请用 SHA-256 识别具体文件。包内不含 BMC 固件或 Inventory R8。

> [!WARNING]
> 这份修改版尚未实刷，载荷没有有效 ASUS 签名。请等业务和压测结束后再安排单机测试。提前准备[原厂 3107 包](https://dlcdnets.asus.com/pub/ASUS/mb/BIOS/ROG-MAXIMUS-Z790-HERO-ASUS-3107.zip)、当前可用镜像、设置备份及磁盘加密恢复密钥。原厂和测试版的 FlashBack 文件名都可能是 `MZ790H.CAP`，请分目录保存。[ASUS 操作说明](https://www.asus.com/support/faq/1038568/)

## 下载校验

| 文件 | 字节数 | SHA-256 |
| --- | ---: | --- |
| S31 ZIP | 14,361,234 | `d20c14ea7b8c53965a68c52619aa3c76c5f48b4cf7ce67401c95bfe57729e5b8` |
| S31 解压后的 `MZ790H.CAP` | 33,558,528 | `b2219ac43e678350f9493dea5847223b5dde155db3c64a58abffbaa51421cda6` |
| ASUS 原厂 3107 包内的 CAP | 33,558,528 | `e900f164cbabec0088ea8f1dd3c0ad932f32a5e14412be814d06cce3a4210f6a` |

在 PowerShell 中进入 S31 解压目录运行以下命令。摘要不一致时请停止使用该文件。

```powershell
Get-FileHash -LiteralPath .\MZ790H.CAP -Algorithm SHA256
```

## 第一次进 BIOS 看什么

打开 **Advanced → IPMI**，先拍下 **Last refresh**、**传感器保护锁**和**上次传感器初始化**。保持“解锁并重新初始化传感器”为“否”，让主机正常进入系统一次，再查带外页面的 CPU 温度、主板温度和已接风扇转速。PSU1 FAN 和 PSU2 FAN 显示电源风扇。

| 看到的状态 | 怎样判断 |
| --- | --- |
| `Not queried` | 菜单还没有显示查询结果。约 60 秒后重新进入子页核对。仅凭这一项无法判断 BMC 失效或保护锁已触发。 |
| `VERSION_ERR` | 在 ASMB10 页面核对当前告警及传感器列表。历史事件、网页传感器数量和初始化锁是不同的信息。 |
| 已锁定｜补登记可用 | 完整初始化受锁保护。补登记机会仍在，不能据此判断允许自动写入。 |
| 未锁定｜补登记已用 | 补登记成功后也会保留标记。先核对实际读数，正常时无需重试。 |
| 暂无记录、未确认完成或记录异常 | 旧版没有 S31 历史。异常中断或变量写入失败也可能留下未完成、旧的或缺失的结果。请结合锁状态判断。 |

**确需手动重试时**，先保存异常记录并核对设备和风扇配置。选择“解锁并重新初始化传感器 → 仅重试一次”，按 F10 保存重启，直接启动到系统。不要同时选择 `Retry failed settings`。处理发生在启动阶段，可能更新 BMC 传感器登记和 CHA1 转速映射。回刷主板 BIOS 未必撤销这些变化。

- **选项回到“否”**仅表示请求已复位。即使初始化还未开始，提前中断启动也可能消耗该请求。请在下次进入 BIOS 时复查结果。
- **选项仍为“仅重试一次”**时，请先取消并确认保存，不要反复重启。若写回“否”失败，当次会停止，残留请求可能在下一次可写的启动中执行。
- **验证 Ubuntu 原生识别**时，请按 [Type 38 验收步骤](S28.md) 排除旧服务的影响。安装过 [S27 配套服务](linux-ipmi/README.md) 的机器出现 `/dev/ipmi0`，仍需核对接口来源。

## S31 复核记录

核查对象为 [03fa427 发布的 S31](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/03fa4273d0366f57f8aae016040f3dca0ec5cf47)。复核保留原始 ZIP 和 CAP。完整测试明细见 ZIP 内的 `offline-verification.json`，增量补丁依赖本地工程和测试输入。

| 检查 | 结果 |
| --- | --- |
| 交付件与复编 | GitHub 回下载件与仓库一致，ZIP 完整性通过。从 S30 工程应用包内补丁后复编，CAP、测试报告和补丁均与发布件逐字节相同。 |
| 固件结构 | UEFIExtract 回读 Setup、AMITSESetupData、P6、R5 与构建结果一致。相对 S30，其余 541 个固件文件相同。相对原厂 3107，内层增加 P6、R5，修改 Setup 资源和 AMITSESetupData，外层仅对应封装变化。 |
| 菜单 | 检查 304 个页面、8,957 个原有控件引用和 121 个变量表项。两行新增只读状态位于手动重试选项上方。保留原有 10 套语言资源，新增内容提供简体中文、繁体中文和英文。 |
| 295 项离线检查 | 逐项复跑通过，包括 45 项状态、44 项重试、31 项 Type 38、40 项 S28/S31 对照。按设计拒绝写入也计为通过。另用 Linux v6.8 的 DMI 解码函数验证 5 份模拟记录。 |
| 新增连续启动模拟 | 在模拟的 UEFI 与 BMC 环境中连续运行 12 次，跨次传递请求、锁、补登记标记和结果记录。核对首次升级、写入被拒、重复回调、提前中断、复位失败及后续成功。此项独立于上述 295 项。 |

**保留的警告**　UEFIExtract 对 ASUS 原厂 3107 和 S31 均报告 3 条微码校验警告，涉及 `00FF0671` 的 `104h`、`105h` 和 `10Eh`。两份镜像的 FIT 表及其引用的 6 个微码块逐字节一致。两者也都有压缩分区元数据和未知节类型提示。未改写这些内容，实际平台如何处理仍待确认。

**仍待实机确认**　FlashBack 能否受理、主机启动、中文显示和 F10 保存、断电后变量保留、ASMB10 传感器实际读数，以及 Ubuntu 能否在无配套服务时自动创建 `/dev/ipmi0`。

## 历史版本

以下旧版供对照。各版实测范围独立，不能用旧版的实测结果代替 S31 验收。

| 版本 | 主要变化 | 验证记录 |
| --- | --- | --- |
| [S30](Z790-HERO-3107-IPMI-RC5-S30-SENSOR-RETRY-FlashBack-CANDIDATE.zip?raw=true) | 手动解锁与单次重试 | [250 项离线检查](S30.md) |
| [S29](Z790-HERO-3107-IPMI-RC5-S29-REFRESH-SENSORS-FlashBack-CANDIDATE.zip?raw=true) | 菜单占位文字恢复、BMC 就绪等待与诊断 | [205 项离线检查](S29.md) |
| [S28](Z790-HERO-3107-IPMI-RC5-S28-LINUX-KCS-FlashBack-CANDIDATE.zip?raw=true) | SMBIOS Type 38 与 Linux KCS 识别 | [165 项离线检查及 Linux 解码](S28.md) |
| [S27](Z790-HERO-3107-IPMI-RC5-S27-SENSORS-FlashBack-CANDIDATE.zip?raw=true) | 传感器补登记、温度与转速显示 | [134 项离线检查](S27.md)，一台机器配合 [Ubuntu 服务](linux-ipmi/README.md) 读到主板温度和风扇转速 |
| [S26](Z790-HERO-3107-IPMI-RC5-S26-BMC-REFRESH-FlashBack-CANDIDATE.zip?raw=true) | 改进菜单刷新 | [100 项离线检查](S26.md) |
| [S25](Z790-HERO-3107-IPMI-RC5-S25-AUTO-LAN-FlashBack-CANDIDATE.zip?raw=true) | 自动选择 LAN 通道 | 已实测通道选择和静态 IPv4 写入 |

### Inventory R8 独立分支

[公开测试样例](Z790-HERO-3107-S25-INVENTORY-R8-PUBLIC-FIXTURE.zip?raw=true) · [本地配对工具](Z790-HERO-3107-S25-INVENTORY-R8-PAIRING-KIT.zip?raw=true)

R8 基于 S25。公开样例绑定测试主机、测试网卡地址和测试证书，仅供复现。已有 6 项网卡选择、24 项库存驱动模拟记录。真实库存上报需要与现场主机和 BMC 匹配的镜像。
