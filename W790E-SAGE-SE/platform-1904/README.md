# ASUS Pro WS W790E-SAGE SE 1904 NATIVE12

同句柄后续观测已看到两个独立密码动作。隔离调用 Setup 的原生 HII 安装例程后，镜像中的 Provider 更新同一 Security 表单，十个语言包均可读回标题。两个原厂 PASSWORD 及其余 IFR 保持一致。完整镜像重建和授权签发缺项见[1904 封装报告](../capsule-1904/README.md)。以下 BDS 和 RAPL 记录保留原测试条件。

**原厂 BDS 已触发 Setup 发布 Security 表单和 ConfigAccess。** 在同一次 Q35 启动中，板上两个 IA32 PEIM、四个 x64 协议提供者、NATIVE12 Provider、AMITSE 和 Setup 都经 PI 调度。HII 数据库通知中有 Security 表单 `0x271e`。安装完成后，Setup 初始化功耗显示时遇到处理器除法异常。F2 已发送，未观察到 Security 页响应或密码动作回调。[同次启动证据](evidence/mixed-max.json) · [Sapphire Rapids CPU 对照](evidence/mixed-sapphire.json)

## 同一次启动的原厂调用链

| 阶段 | 实际结果 | 证据来源 |
| --- | --- | --- |
| 读取平台 PCD | 1904 原厂普通、恢复 PEI 卷内的 PcdPeim RAW 都把 `914aebe7-4635-459b-aa1c-11e219b03a10 / 0x0A` 映射为 UINT64，值均为 `0x80000000`。本地 token 分别为 66、21。DXE RAW 没有该映射。 | 从原厂 CAP 静态回读。每份 FFS、PE/TE、RAW 的 SHA-256 及映射位置见报告。 |
| AMITSE 读 ECAM | 单独投放原厂 AMITSE。模块从 `+0x7fd` 的 Get64 返回，在 `+0x807` 存值，继续到 `+0x907`。同一进程用只读 QMP 从模块 `+0x83340` 取得 `0x80000000`。 | 原厂代码实际执行。Q35 测试平台用未改指令的 OVMF PCD 服务提供从本板读出的值。 |
| AMITSE 的第二次查询 | `e7ccb2db-c180-4b42-8604-4689a7f610ad / 2` 对应普通 PEI RAW 中的第一个本地 token。其上电默认值是 152 个零字节。补入该默认值后 GetPtr、GetSize 均返回。再提供本板 `AMITSESetupData` 自由格式文件后，AMITSE 驻留，FormBrowser2.SendForm 指向其可执行映像。 | 原厂代码实际执行。该自由格式文件在 1904 原厂和 NATIVE12 中逐字节相同。 |
| 板级 HOB | 混合架构 OVMF 在 PEI 阶段正式调度原厂 SiliconDataInitPeim 和 CsrPseudoOffsetInitPeim。该次启动的 DXE HOB 链表中同时出现 `7650a0f2-0d91-4b0c-923b-bdcf22d16435` 和 `5921e6f4-d672-45ca-bff1-3447a41e214a`。 | 原厂 PEIM 执行，夹具只读枚举 HOB。 |
| 四项协议到达 | SiliconDataInitDxe、CsrPseudoOffsetInitDxe、RegAccessDxe、CmosDxe 提供下表四项协议，Setup 可见的 DEPEX 从 `0x1cb`（6/10）到 `0x3ff`（10/10）。在纯 x64 对照中，只有 CmosDxe 注册成功，掩码为 `0x3cb`。 | 原厂驱动执行，UEFI 协议通知和 LocateProtocol 相互核对。 |
| 启动原生浏览器和 Setup | AMITSE 的 FormBrowser2 方法位于真实 AMITSE 映像内。Setup 注册协议通知后，测试程序调用原厂 BDS 已安装的公开架构入口。BDS 完成控制器连接，真实发布 `dbc9fd21-fad8-45b0-9e78-27158867cc93`。Setup 的通知回调 `+0x1078` 被调度。 | 原厂代码实际执行。夹具按阶段切换 Q35 ICH9 的 PMBASE，分别满足 OVMF 和板上固件的计时端口。 |
| 发布 Security | Setup 安装自己的 ConfigAccess，通知中 Callback、RouteConfig 分别核对到 Setup `+0x1a75f8`、`+0x1a7aa4`。HII 的 NEW_PACK 事件携带原 formset 及 Security 表单。QMP 读回非空 owner 句柄、HII 句柄和安装成功标志 1。这次发布时，两个独立密码 ACTION 尚未出现。 | 原厂代码实际执行。夹具订阅公开通知并核对返回后的状态。 |
| 接收键盘 | `max` 和 `SapphireRapids-v4` 的 TCG 实测均把 `MSR_RAPL_POWER_UNIT (0x606)` 读成 0。原厂 Setup 在功率换算处 `+0x36ec` 停于 #DE。两种型号的控制台异常均指向同一处。 | 原厂代码实际执行。F2 由 QMP 发送，Security 页尚无键盘响应证据。 |

TCG 地址列表记录已翻译的指令块。Get64 的返回值另由 QMP 读取，Setup 的安装结果另由 HII 通知和句柄读回核对。BDS 调用前，Setup 的 HII 和 ConfigAccess 计数均为零；上表中的安装事件发生在调用之后。[IA32 PEI 对照](evidence/pei-ia32.json) · [BDS 前后观测](evidence/mixed-max.json)

继续验证所缺的是能向来宾提供有效 Intel RAPL 功耗单位的 CPU 环境。本轮的两个原厂 PEIM、菜单资源和四个 DXE 提供者都已找到并正常运行。可用同板实机验收，或在支持 RAPL 的 Linux KVM 环境复核，后者尚未在本项目运行。[QEMU RAPL 平台说明](https://www.qemu.org/docs/master/specs/rapl-msr.html) · [一页实板验收表](../native-path-1904/1904-board-acceptance.pdf)

## 四个原厂 DXE 提供者

| Setup 依赖 GUID | 提供组件与 FFS GUID | 安装调用 RVA |
| --- | --- | --- |
| `fd480a76-b134-4ef7-adfe-b0e054639807` | RegAccessDxe · `56d60ee4-5ccf-485c-bbbb-fedae2b24146` | `0x11b2` |
| `83e72b1e-6842-407c-96c3-6bdee8255034` | SiliconDataInitDxe · `fe9af6aa-17f9-4a67-b009-e37579385de5` | `0x1329` |
| `07e53e7b-e480-480d-b74d-21ae179b7178` | CsrPseudoOffsetInitDxe · `41fa68ea-3af0-458b-afd5-1eefe9dd6f66` | `0x13ba` |
| `9851740c-22e0-440d-9090-ef2d71c251c9` | CmosDxe · `3237418a-478c-4700-b59f-768e2ccbc726` | `0xdb9` |

源码逐项从原厂 PE 的 GUID 引用、调用编码及依赖表达式重验注册位置。组件名称按公开 GUID 目录标注。[原厂绑定验证](producers.py) · [版本独立的组件及 PCD 摘要](evidence/x64.json) · [UEFITool GUID 目录](https://github.com/LongSoft/UEFITool/blob/new_engine/common/guids.csv)

## 口令、F10 与实板验收

| 验收项 | 本轮执行结果 |
| --- | --- |
| 授权 A→B、退出重进、断电重启、授权清除 | 四个独立 QEMU 进程共用同一份 VARS，重跑 40＋102＋42＋54＝238 项。输入和动作由冻结的 NATIVE12 源码夹具执行，镜像中回读的 Provider 在各次启动实际加载。宿主解析关机后的四个 VARS，依次为启用第 2 代、清除第 3 代、重新启用第 4 代、第 4 代不变。原生 Security 发起的 A/B 流程待验。 |
| 错误旧密码、取消、密码动作写入被拒 | 测试夹具在改密和清除两条路径分别验证。失败写入由 OVMF 变量服务返回 EFI_INVALID_PARAMETER，原记录逐字节保留，原有效口令 B 仍可认证。 |
| 密码动作成功，之后普通设置的 F10 保存失败 | 原生场景未触发。F10 失败后的凭据、普通设置、冷启动后 A/B 结果均待验。静态回读表明密码动作与普通设置各有写入点。 |
| 现场操作 | 沿用既有一页表，分别记下菜单、F10、彻底断电前后、授权清除与退出重进的实测值。本轮无实机刷写。 |

238 项在 `40270c1` 已有历史结果，`ba967f6` 记录了上一轮调用链停点。本目录的回归日志由本轮新启动产生。[本轮回归](evidence/regression/result.json) · [本轮 VARS 读回](evidence/regression/vars.json) · [原生菜单及 F10 静态绑定](../native-path-1904/evidence/bindings.json)

## 复现

从项目根目录运行。命令使用 Python 3.11 以上、既有 Zig/QEMU 工具包及本板的已校验 CAP。开发树将下列命令的 `W790E-SAGE-SE/platform-1904` 换为 `local/tracks/W790E-SAGE-SE/platform-1904`。独立公开检出可加 `--stock`、`--tools`、`--work` 指向已有文件和项目盘的 `.tmp-codex`。混合架构使用 Debian 官方包内的 `OVMF_CODE_4M.fd` 与空白 VARS，两者的摘要在解包时校验。[Debian 官方下载与 SHA-256](https://packages.debian.org/bookworm/all/ovmf/download)

```powershell
python -B W790E-SAGE-SE/platform-1904/run.py --case stock-browser
curl.exe -fL --output .tmp-codex/W790E-SAGE-SE/platform/ovmf-bookworm.deb https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2022.11-6+deb12u2_all.deb
python -B W790E-SAGE-SE/platform-1904/mixed.py --setup
python -B W790E-SAGE-SE/platform-1904/mixed.py --setup --cpu SapphireRapids-v4
```

省略 `run.py` 的 `--case` 可重跑四组纯 x64 对照。`pei_control.py` 可单独重跑 IA32 PEI；`mixed.py` 的 `--bds`、`--restore-timer`、`--inventory` 分别重现原厂 BDS 连接、切回 Q35 计时器、装载本板 SMBIOS 服务的中间状态。每次生成的 CODE、VARS 和完整 VM 日志保存在新建的项目缓存子目录。所有公开结果仅含组件摘要、测试口令判定和虚拟机观测值。
