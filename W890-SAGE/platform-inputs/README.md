# Pro WS W890-SAGE 0603 同次冷启动的平台输入

本轮检查以 [`63cb18b`](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/63cb18b44b39e2b532c87934fce7604c66c8c23f) 为基线。在下列工程输入中未找到可冷启动本板 PCD 与原厂 DXE 的配套虚拟平台、可恢复的本板虚拟机或完整 BSP。原厂 CAP 和正确的 PCD 组件均已核实。直接用本板 BIOS 区启动普通 Q35 时，两次均停在 SEC 临时存储的首次写后读回，尚未到达 PcdPeim。[原厂复位实测](stock-reset.json)

## 查过的输入

| 输入 | 证据与判断 |
|---|---|
| 研发树、构建输入、固件包、私有证据包，本板参数工程的 `bios_raw`、`boards`、`work`、`out` | 八个目录共 35,931 个普通文件。逐层读取 67 个容器，按内容去重为 62 份，含 33,408 个普通成员。检查了 39,178 份来源与配置文本，未发现平台 DSC/FDF 等构建描述或 EDK II PCD 配置节。此次读取无错误、无超限跳过。研发仓库本地可达历史的 7,204 个不同改动路径中也没有匹配的描述文件名。[归档盘点](archive-inventory.json) |
| 原厂 ZIP 与本板 CAP | ZIP 内含 CAP、CFG、BIOSRenamer 与 ME 更新文件。CAP SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。从 CAP 验证了原厂 PcdPeim、PcdDxe 的 PE 及 RAW 段。本板 v7 PEI 数据库有 383 个局部 token，RAW SHA-256 为 `3d34827d9e11c55f541f7968a733bce292e2012a62d1df7d04d6909a1056ff24`。`0x20` 指向 8 字节零初始化存储。[组件指纹](media-inventory.json) |
| 本板发布树、工作目录与虚拟介质 | 基线提交的本板目录共 86 个文件。另按磁盘、保存状态及配置扩展名检查了工作目录与项目缓存，并读了候选二进制的首尾签名。研究树中的 5 个 FAT 映像和 11 个 ISO 属于其他板的诊断介质，1 个 RAW 是 Z790 构建中间件。其他板缓存还含启动 ESP、纯 NV 变量卷及提取出的固件节。未识别出本板的磁盘与可恢复机器状态组合。[介质盘点](media-inventory.json) |
| 本板参数目录中的 `snapshots` | 六份 JSON 分别是 S04–S09 设置分析记录。逐一核对了内容寻址文件名、板型、CAP 摘要及与 `current` 对应文件的完整字节。合计 1,040 条设置记录。[快照分类](media-inventory.json) |
| QEMU 及名称相近的候选 | 核对了离线 QEMU 11.1.0 安装包的 12 份 EDK II FD。供货 x64 CODE 的本地 `0x20` 描述符为 `0x040001A4`，宽 4 字节。另一个项目内 Q35 测试 CODE（SHA-256 `c5f491455c4fc14890687d077b46880843a2c8ab679de451e6c4c56a204ca44b`）虽然有不同的 DXE 数据库，PCD 可执行文件和该 token 描述符仍与通用 OVMF 相同。研发树中简称 `W890_SAGE_0603` 的另一组旧资料，其来源脚本绑定 W890E-SAGE SE 的 CAP 摘要 `c7b12934…`。[两份 CODE 的二进制读回](media-inventory.json) |

归档统计覆盖报告中的八个稳定目录。介质检查另外覆盖各板工作区及当时的其他项目缓存，只发布分类、计数和公开输入的指纹。其他窗口增删临时文件会改变缓存计数。

## 原厂 BIOS 区在 Q35 上的结果

根据本板 Intel Flash Descriptor 读取 `FLREG1 = 0x3FFF1000`，从 64 MiB SPI 中取出区间 `[0x01000000, 0x04000000)`。这 48 MiB 的 SHA-256 为 `749ec613464329ae56d77becbd9f5583fa5699f6b50f188db121f2b33ed69eed`。两次均以未改动的区域作只读 ROM，从 CPU 复位向量启动独立的 QEMU 11.1.0 进程，使用 Q35/TCG、一个 vCPU、512 MiB RAM、无网络。[启动与只读观测程序](reset_probe.py)

两次都从 `0xFFFFFFF0` 执行本板代码。原厂 SEC 访问本次启动的 2 MiB 临时区，在 `0xFE800000` 写入后期望读回 `0xA55AA55A`，实读 `0xFFFFFFFF`。QMP 的物理地址映射显示该区全部落在只读 `pc.bios`。固件进入失败分支、输出 POST `D1`，八次运行采样都在原厂 SEC 文件 `5B94E419-C795-414D-A0D4-B80A877BE5FE` 的 TE 节 `+0xD9A` 自循环。TCG 执行记录、原厂指令字节及来宾寄存器均已核对。在本次 Q35 配置中没有验证到可恢复这段可写临时存储语义的普通选项。[两次冷启动和临时存储读回](stock-reset.json)

## 四个事件的观测状态

| 事件与预期提供者 | 同一次原厂 ROM 冷启动的状态 |
|---|---|
| ① 本板 PcdPeim 初始化数据，本板 PcdDxe 提供局部 `Get64/Set64(0x20)` | 停在 SEC。原厂 PCD 未被调用，没有读写返回值。 |
| ② 原厂 `56D60EE4…` 发布 `FD480A76…` | 未到 DXE，没有协议安装状态。该驱动在上轮的组件回放中曾注册成功。 |
| ③ 原厂 Setup `899407D7…` 登记 HII formset `7B59104A-C00D-4158-87FF-F04D6396A915` | 未观察到驱动进入或登记。上轮 OVMF 环境中已有的 FormBrowser2 由 OVMF 的 `SetupBrowser.efi` 提供。 |
| ④ ASUS 浏览器显示 Security `0x271D` 并响应按键 | 没有进入页面。尚无管理员登记独立密码、原生 Ai Tweaker 错密拒绝、正密放行或退出重锁的按键记录。页签、子页、原厂 Administrator/User、F10、冷启动读回及 Esc 也待原生验证。 |

通用 OVMF 中 AMITSE 读 8 字节而服务声明 4 字节的停点直接沿用基线记录。本轮新测的是上述原厂 ROM 复位路径。[基线 PCD 停点与浏览器归属](../native-startup/browser/result.json)

## 继续验证所需的最小输入

优先提供**能冷启动非 E、非 SE 的 W890-SAGE 0603 原厂 DXE 的虚拟平台包**，包括匹配的机器型号或机器模型、启动配置、CODE 及配套的初始变量模板。若该平台从原厂复位向量启动，它需能执行已定位的 SEC 临时存储流程。QEMU 11.1.0 是本轮复现版本，其他平台使用其实际要求的兼容版本。

可恢复的虚拟机也可作为输入，需要相互匹配的保存状态、磁盘及 backing 链、固件和变量、创建快照时的机器类型、CPU 与模拟器版本，并能用同一套文件另行冷启动。源码交付则需要实际的平台 BSP、DSC/FDF 及所引用的包或二进制模块、工具链版本和 QEMU 启动配置。本板原厂 CAP 与 383-token 数据库已有。

**拿到输入后的第一个验收事件**是在一次全新冷启动中，确认活动 PCD 协议由本板 PcdDxe 提供，`0x20` 宽 8 字节。用同一个启动编号记录原厂调用者读取初值、保存本次分配的页面地址、写调用返回以及同一来宾的读回结果。之后按表中顺序核对协议、表单与按键。表单登记须关联本板 formset 和发布它的 Setup 句柄，按键须关联实际处理它的 ASUS 浏览器。

## 离线复现与回归

在工程根目录执行。`$public` 指向含 `63cb18b` 的本地发布检出，`$qemu` 指向带配套 `share` 目录的 QEMU x86-64 11.1.0。供货安装包检查使用离线 7-Zip。

```powershell
$board = 'local/tracks/W890-SAGE'
$run = "$board/platform-inputs"
$work = '.tmp-codex/W890-SAGE-inputs03/reproduce'
New-Item -ItemType Directory -Force "$work/tmp" | Out-Null
$env:TEMP = $env:TMP = $env:TMPDIR = (Resolve-Path "$work/tmp").Path
$stock = "$board/baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP"
python -B "$run/audit_archives.py" --project . --parameter-project ../BIOS-Parametrorum-Praedefinitorum
python -B "$run/inspect_media.py" --project . --history $public --work "$work/media" --report "$work/media.json"
python -B "$run/reset_probe.py" --firmware $stock --qemu $qemu --work "$work/reset" --report "$work/stock-reset.json"
```

在公开检出中，脚本目录为 `W890-SAGE/platform-inputs`。`--project` 和原厂 ZIP 分别指向本地输入树与离线文件。若保留了另一个候选 CODE，可向 `inspect_media.py` 传入 `--candidate-code $candidate` 复核其 PCD。报告的 SHA-256 汇总见[校验清单](SHA256SUMS.txt)。

已用基线提交的两个 EFI 和七个测试输入核对 Git blob，重新执行七次 QEMU 冷启动。37 组均通过，独立读取最终 VARS 确认授权清除后的第 4 代凭据和 F10 写入的测试值。W890-SAGE 原厂 ZIP/CAP 均接受，同尺寸、同版本的 W890E-SAGE SE 0603 CAP 在真实校验器中退出码为 1。[回归结果与输入摘要](vm01-regression.json) · [回归复现命令](../native-startup/qa/README.md)
