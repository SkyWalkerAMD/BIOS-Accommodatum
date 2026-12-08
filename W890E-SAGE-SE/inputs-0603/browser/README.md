# 0603 原厂浏览器接口与来源

在 ASUS Pro WS W890E-SAGE SE 0603 中，AMITSE 会发布和撤销一个空接口，Setup 用同一 GUID `71202eee-5f53-40d9-ab3d-9e0c26d96657` 注册协议通知。这是原厂代码中可以配对的连线。现有执行记录尚未观察它触发，调用约定也没有提供页面 ID、认证角色或拒绝导航的返回值。[原厂模块配对](../module-identity.json)

| 原生操作所需信息 | 可归因的输入 | 仍需原厂证据 |
| --- | --- | --- |
| 当前活动页面 | Setup 的 HII 表单声明给出页号。标准 FormBrowser2 的 `SendForm` 可指定起始页 | 浏览器选中页变化时的活动 HII handle、FormSet、FormId 及访问边界 |
| 平台管理员登记 | Main 的 `Access Level` 有 Administrator/User 条件文本。既有测试由测试程序给出管理标志 | 已通过本次原厂登录的管理权限，及切换用户或退出后的失效时刻 |
| 离页、首次绘制、受保护输入 | 0603 的根菜单进入 Ai Tweaker 的引用未置回调位。全局 Setup 通知未携带页号 | 原厂离页通知、首次呈现前能拒绝导航的接口、同次受保护输入的分派时序 |
| HII 刷新与普通重绘 | 基线测到 OVMF HII Database 发出目标包的变更通知 | 原厂浏览器在活动页撤权及重新读取表单的时刻，同页普通重绘保持一次访问的依据 |

## 原厂 PE 和既有来宾观察

按本地参考头声明的 GUID 封装格式，在经原厂 CAP 校验的整个 Setup 与 AMITSE PE 中逐个查找完整 16 字节常量。FormBrowser2、HiiConfigAccess、HiiDatabase 在 Setup 中分别出现 2、1、1 次，在 AMITSE 中分别出现 1、0、1 次。常量命中只能证实字节存在，不能判定哪个模块安装、使用或成功调用了协议。静态零命中也允许外部传入协议等情形。[原厂及基线观察读回](interfaces.json)

从 `1d685fe` 的既有来宾逐事件文件重建结果。在单独浏览器测试中，最后一份快照是事件 37，原厂 AMITSE 入口开始于事件 66。在组合测试中，两个事件分别是 113、142。两份快照各有 1 个 FormBrowser2，SendForm 落在 AMITSE 镜像中的实例为 0，原厂 Setup 的 HII 列表和回调所有者也均为 0。两次在入口开始后均没有新快照，探针未调用原厂 SendForm。关于后续发布以及真实管理身份的结论仍然开放。[读回程序](check_interfaces.py)

## User Manager 与口令提示通知

两项线索均能在其他原厂 DXE 中核实至服务调用。下表模块名及两个 AMI 通知的名称取自本地 UEFITool NE A69 字典，调用方向由原厂 CAP 独立核对。[原厂读回](stock-consumers.json)

| 原厂 FFS | 经 0603 核对的行为 | 与原生 Security 会话的关系 |
| --- | --- | --- |
| `beaeffe1…`，RedfishPlatformConfigDxe | `LocateProtocol` 查找 EFI User Manager 并调用其接口。带有 `x-UEFI-redfish` 文本的模块在 `0x60` 表达式分支把操作数交给该查询，将单字节结果写回。此分支编号与标准 `EFI_IFR_SECURITY` 一致 | 确认了 Redfish 模块对 User Manager 的依赖。未见对原厂 Setup 登录角色的绑定或真实实例调用结果。本板原厂 Setup Forms 包中 `EFI_IFR_SECURITY` 计数为零 |
| `9d0cea63…`，DxeFrb | 分别为 `AmiTsePasswordPromptEnterGuid` 与 `AmiTsePasswordPromptExitGuid` 调用 `CreateEvent`、`RegisterProtocolNotify`，两个通知使用不同的事件回调 | 核实到提示开始和结束的订阅方。这条静态记录未给出验证结果、用户角色、活动表单或拒绝绘制的权限，触发时间也未实测 |

两份 FFS 均由同一原厂 CAP 展开并核对完整 SHA-256。重放只需本板已有模块读取器与 CAP。可选的 `--dictionary` 接受本地 A69 可执行文件，检查文件哈希及五条名称映射，程序仅读取该文件。[原厂消费者核查源码](stock_consumers.py) · [原厂 Forms 声明计数](../../native-0603/interface/stock-interface.json)

## SDK、源文件及归档

| 本地输入 | 范围 | 来源判断 |
| --- | --- | --- |
| 本板研究源码目录 | 933 个文件，其中 595 个属于核查的源码或构建文件类型 | 包含研究适配器、恢复的结构和模拟测试 |
| 本板历史证据 ZIP | 4,636 个成员，其中 641 个属于上述文件类型 | 包含研究源文件、分析结果和历史采样材料 |
| 跨板测试组件 ZIP | 本板源文件子目录中有 930 个文件，其中 593 个属于上述文件类型 | 组件源码与本地研究有重合 |
| 相邻工程的本板 `runtime-bindings.json` | 整份 CAP SHA-256 相同，FFS 为 `f44363d2…`，FormSet 为 `56a192db…` | 该记录声明的验证方法是静态 HII 绑定，目标模块和 FormSet 均与本板 Security/Ai Tweaker 不同 |

逐项搜索了可能的 EDK 浏览器扩展、显示引擎、UEFI User Manager 以及 AMI/ASUS Setup 协议的头文件名和源码标识。核查的三组本板输入均无这些名称和签名命中，也没有 SDL、VFR、INF、DEC 等板级构建文件。相关工程保存的通用 UEFI 头可读出 FormBrowser2 的 `SendForm`、`BrowserCallback`，HiiConfigAccess 的三项配置方法，以及 HiiDatabase 的包通知等方法。头文件来源和归一化换行后的哈希见清单。没有找到可与两个原厂 PE 配对的 EDK 扩展安装记录、AMI 浏览器 SDK 或获支持的逐页权限接口。搜索的标识和文件类型均列于源码，其范围之外可能另有接口。[清单](local-inventory.json) · [扫描程序](inventory.py)

## 历史 Main 观察的证据层级

归档的会话记录写有本板型号与版本，标记为实机采集。历史清单将所见页面记为原厂 Main，标明结构取样在 Setup 之后，记录的密码操作数为 0。核对程序用清单中的长度与 SHA-256 在归档中找到对应结构包。历史解析器和归并记录均未给出生产浏览器回调的管理权限。[归档读回](local-inventory.json)

另按历史清单的每个 PNG 条目在归档内核对长度及 SHA-256，使用本机 Windows 英文 OCR，仅累计预设标签。21 个 PNG 条目均命中。1 个同时识别出 `Setup`、`BIOS Information`、`0603`，在同一截图上同时识别出这些标签、`Main` 与精确板号 `W890E-SAGE SE` 的条目为 0。这为历史 0603 Setup 画面提供旁证，精确板号和活动 Main 仍取自历史记录。该结果也未观察到实时授权。计数单位是清单条目，同内容副本可能重复。[OCR 结果](archive-screen-counts.json) · [本地内存核查程序](check_archived_screens.ps1)

## 离线复核

从本目录运行公开检查，`$cap` 为 SE 原厂 0603 CAP 或容纳它的 ZIP。脚本只读取 CAP 与检出中的 `native-0603/results/native-results.json`，后者按 `1d685fe` 的清单 SHA-256 验证。

```powershell
python -B .\check_interfaces.py $cap --check .\interfaces.json
python -B .\stock_consumers.py $cap --check .\stock-consumers.json
```

本地材料所有者可另外复现来源清单。下例的 `$local` 指本工程的 `local` 目录，`$boardMap` 指相邻 BIOS 参数工程中 `boards/asus-pro-ws-w890e-sage-se/maps/runtime-bindings.json`。Windows OCR 使用 Windows PowerShell 5.1 和已安装的 en-US 识别语言。PNG 保持在内存中，输出仅包含计数。其他引擎或语言包的 OCR 结果可能不同。

```powershell
$context = Join-Path $local 'BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip'
python -B .\inventory.py --board-source "$local/BIOS/W890E-SAGE-SE" `
  --board-evidence $context --project-components "$local/BIOS-firmware/BIOS-latest-test-components.zip" `
  --reference-headers "$local/BIOS/Z790-HERO/analysis/hero_ipmi_setup_m1/source/reference" `
  --board-map $boardMap --check .\local-inventory.json
powershell.exe -NoProfile -File .\check_archived_screens.ps1 -Archive $context
```

## 可用于继续接入的材料

可用的厂商源码或扩展说明需能与本板两个原厂 PE 的完整 SHA-256 或厂商构建清单对应，并说明接口提供者、注册方式、会话权限来源、离页与刷新事件、拒绝绘制和输入的时机。AMITSE 名称和 Setup 的通用版本文本不足以确认构建身份。若由厂商提供运行记录，保留相同构建身份、事件先后顺序、拒绝或放行状态及绘制和分派计数即可。[原厂镜像身份](../module-identity.json)
