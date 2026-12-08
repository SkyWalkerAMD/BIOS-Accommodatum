# ASUS Pro WS W890E-SAGE SE 0603 板级 HOB 与原生菜单接口

已从原厂 CAP 确认目标 HOB 的条件创建者，并在 Setup 与 AMITSE 之间找到一条可以双向核对的 Setup 进入通知。平台 PEI 和 FSP-M 使用各自的 HOB 列表。现有工程材料中仍缺可运行的 SE 板级模型或可恢复快照，也缺能在当前原厂会话中同时取得平台管理权限、活动页和显示前拒绝权的接口。本轮没有启动虚拟机。原厂 Security 登记与 Ai Tweaker 的错密、正确输入尚无新的原生运行数据。

## 谁创建板级 HOB

目标为 GUID-extension HOB `7650a0f2-0d91-4b0c-923b-bdcf22d16435`。检查器在 27 个可识别固件卷内检查了 149 个 PEI 可执行节，其中 4 个映像含完整 GUID。下表区分各自的调用行为。[原厂代码核对](pei/README.md) · [原厂 PEI 读回](pei/readback.json)

| 所在环境 | 原厂 FFS 身份 | 原厂代码能证明的行为 |
| --- | --- | --- |
| 平台 PEI，IA32 PE32 | `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f` | 从入口检查就绪 PPI。进入初始化分支后查找本环境的 HOB，缺失时调用 PEI `CreateHob` 并写入目标 GUID，随后安装标记 PPI。本机工具字典将此文件称为 `SiliconDataInitPeim`。 |
| FSP-M，IA32 TE | 同一个 `c7d9baf4…` 文件 GUID，另一份映像 | 在 FSP-M 自己的 PEI 上下文中也具有上述创建路径。两份映像的哈希和 DEPEX 分别记录。 |
| FSP-M，IA32 TE | `817b8ce3-be6a-4726-bf4c-a6bf690614f2` | 原厂入口经 `DataInitPreMemTable` 调用 `SiDataInitPreMem`，目标缺失时同样可创建。另有一处引用只查找 HOB。这里两个名称来自原厂任务表。 |
| 平台 PEI，IA32 PE32 | `9faad0ff-0e0c-4885-a738-bab4e4fa1e66` | 取 FSP 内存初始化返回的 HOB 列表，再取当前平台列表。只有两边已经存在匹配项时才从 FSP 项向平台项复制。 |

FSP-M 的原厂信息头记录 `GNRSRFSP`、镜像修订 `0x02000150`，配置签名为 `GNRUPD_M`。平台 PEI 卷的优先调度表（PEI Apriori）共 25 项，平台版本的 `c7d9baf4…` 排第 10。FSP-M 中的 `817b8ce3…` 要求前述标记 PPI。优先表仅在其所属卷内排序。确定具体冷启动中哪次创建先成功、哪个实例被移交给 DXE，仍需那次启动的记录。[卷与顺序读回](volume-order.json)

另用 UEFIExtract 独立展开整份 CAP。2,343 个叶文件中有 6 个含目标 GUID，分别为上述 4 个 PEI 映像、1 个 DXE 和 1 个 SMM 映像。两种提取方法对 PEI 命中一致。名称别名另由本机已有工具字典核对。[独立复核与名称来源](pei-review/README.md)

## 原生菜单接入

在这版 CAP 中，AMITSE 的两条代码引用使用同一 GUID `71202eee-5f53-40d9-ab3d-9e0c26d96657`。两条路径都进入发布并撤销空协议接口的函数。原厂 Setup 使用同一 GUID 创建事件并注册协议通知。检查器从原始 PE 核对了双方的参数、Boot Services 表及调用。这个通知没有角色或表单参数，通知函数也没有供浏览器接受或拒绝导航的返回值。现有记录未观察到它在本板上触发。[原厂模块与通知配对](module-identity.json)

| 原生路径需要的输入 | 0603 现有证据 | 尚待核实 |
| --- | --- | --- |
| 已认证的平台管理员 | 原厂 HII 有 Administrator/User 身份显示。既有菜单测试的权限标志由测试程序提供 | 当前原厂会话的权限提供者、权限有效期，以及普通用户尝试登记时的拒绝 |
| 活动页与离页 | 原厂 HII 给出 Security `0x271d`、Ai Tweaker `0x2713`，根菜单到 Ai Tweaker 的引用没有回调标志。已确认的协议通知参数中没有当前表单 | 浏览器实际选中的 HII handle、FormSet、FormId 和离页时刻 |
| 首次绘制、输入之前鉴权 | 已定位全局通知的发布者和订阅者。上轮的错密/正确顺序来自编译后的菜单组件及测试调用方 | 原厂可拒绝的导航入口、首次绘制、受保护输入分派的真实顺序和计数 |
| HII 刷新 | 基线 OVMF 的 HII Database 发出过真实包变更通知 | 原厂活动页收到更新后撤权、同页普通重绘保持授权 |

另有两个值得区分的 0603 原厂模块。Redfish 配置模块查找并调用 EFI User Manager，用于配置表达式求值。另一模块订阅口令提示的开始和结束通知。两条路径都未证实能取得当前 AMITSE 会话的已认证管理员身份。[原厂消费者读回](browser/stock-consumers.json)

现有资料还包括通用 UEFI 接口头、本板研究适配器、其他 FormSet 的静态参数绑定和历史 Main 页采样。可配对的原厂二进制为 Setup `c1cf9d755c2ea043d44f19fdf4009cf8b12b03f85e8939034de19ee18251b72e`、AMITSE `43f80bf738e0b1101431b7319a8a9c0060655e708f22f5b6379620aee862e6fe`。Setup 的 FFS 版本文本为 `1.0`，AMITSE 的 FFS 没有版本节，两者的 PE 调试目录均无 CodeView 身份。请求 SDK 时可用完整 PE 摘要或对应的厂商构建清单匹配。[逐项来源和适用范围](browser/README.md)

## 运行环境与上次停点

本地核查覆盖 17 个 ZIP 的 33,203 个成员、SE 研发及共享资料。SE 证据包内的 24 份启动命令均使用 Q35、TCG 与 edk2。未发现匹配 SE 0603 的机器模型或可恢复快照。相邻 W890-SAGE 的 CAP 摘要与 SE 不同。[环境清单与排查范围](environment/README.md)

在 `1d685fe` 的原始记录中，Q35 直启止于原厂 SEC。OVMF 中指定 HOB 匹配 0 次，Setup 缺少两个板级协议，第一个板级 DXE 的 `StartImage` 返回 `EFI_NOT_FOUND`。原厂 AMITSE 已执行，Setup 入口未观察到，原厂菜单未到达。本轮未获得改变这些运行条件的输入。原生错密时的绘制次数、输入分派次数以及正确放行后的顺序均为未测。离页和刷新撤权、原厂 Administrator/User 操作、F10 保存及冷启读回、Esc 放弃仍待这条原生路径通过后验收。[基线运行记录](../native-0603/results/native-results.json)

本轮重算了 `1d685fe` 原厂启动交付清单中的 28 项摘要，并在本板运行主机侧 `check-offline.py`。5 个 x64 对象编译成功，已有的 1,844 项密码核心断言通过。

## 继续所需的最小材料

| 目标 | 板型与版本 | 最小材料及可解开的步骤 |
| --- | --- | --- |
| 识别一次实际冷启动中的 HOB 创建者 | ASUS Pro WS W890E-SAGE SE，原厂 0603 | 该次启动的脱敏 PEI 事件记录，区分平台 PEI／FSP-M，保留文件 GUID、目标 HOB GUID、创建返回值和交接顺序。可验证静态归因在该次启动的实际结果。 |
| 在虚拟机中到达原厂 Setup | 同板同版，CAP SHA-256 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` | 能运行该版 PEI 的板级模型与最短启动命令，或该模型可恢复的脱敏快照与恢复命令，注明模拟器及设备模型版本。检查 HOB、两个板级协议、Setup 入口，再验证菜单是否可交互。 |
| 接通原生 Security 与 Ai Tweaker | 同板同版，能与上述两个 PE 对应的 ASUS/AMI 构建 | 厂商源码的相关部分或受支持的扩展头文件及注册／时序说明，覆盖已认证角色、活动页、离页、首次绘制及输入前拒绝。可在可运行的原厂环境中完成一错一对的原生验收。日志只需角色、事件、状态和计数。 |

## 离线复现

在公开检出的本目录使用 Python 3。将 `$stock` 指向原厂 SE 0603 CAP 或内含该 CAP 的 ZIP。以下命令直接读取固件和记录，分别核对创建链、卷内调度、模块与通知，以及旧来宾快照所在时刻。

```powershell
python -B .\pei\stock_pei.py $stock
python -B .\volume_order.py $stock --check .\volume-order.json
python -B .\match_build.py $stock --check .\module-identity.json
python -B .\browser\check_interfaces.py $stock --check .\browser\interfaces.json
```

本地材料持有者可以按分项报告复现归档筛查和独立校验。原始现场采集、虚拟机状态及原厂镜像均未随此交付发布。逐文件摘要见 [SHA-256 清单](SHA256SUMS.txt)。
