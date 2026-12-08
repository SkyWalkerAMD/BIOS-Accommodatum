# A5709 0603 本地 Setup 登录的只读观测

**要回答的问题**是 Security 打开和提交同一个 `0xFFD0` 动作时，登录所有者能否两次确认同一名已认证的 Administrator。还要区分在 Setup 内重新认证和退出 Setup 后重新认证。可交给维护方的最小输入是一份与 0603 匹配的所有者接口声明或源码片段，能指出本地认证成功、旧登录失效以及 Security 接收这两个结果的调用位置。[维护方请求](maintainer-request.zh-CN.md)

## 已有 0603 证据

| 来源 | 实际核对到的结果 |
|---|---|
| 原厂 AMITSE | 本地交互提示中的比较结果区分 Administrator、User 和未匹配。随后发出的角色通知已换算权限，User 也可能得到权限值 2。`AmiTsePasswordPromptExit` 在成功和失败时都出现。`integration05` 的 `native_visit` 计数跟随外层浏览器访问。Security 取得本次真实角色和失效事件的接口仍待确认。[原厂回读](validation.json) |
| 整包离线审查件 | 用 `integration05` 和 `packaging05` 重建，CAP、从 CAP 取出的 AMITSE 和验证报告均与原件逐字节相同。实际执行回读模块的表单生成函数，在 Security `0x271D` 上产生一个 `0xFFD0`。实际执行其身份检查时，`w890_0603_platform_owner()` 返回空，改密框在打开前被拒绝。[回读程序](../selection-cap-0603/readback.py) |
| 0603 实板存档 | 17 张原始采样图均与采集清单及归档的独立解码记录匹配。逐页 CRC、整段 12,989 字节的 CRC32 和 SHA-256 均一致。采集器记录的是退出 Setup 后的结构，选定的五个对象已导出。整体采样标明 `PARTIAL`，未同时确认两个运行模块的标识，密码操作数为零。同批的 HTTP 200 属于 Redfish 管理会话退出。该记录没有本地登录时序。[采样复核](check_capture.py) |

## 已核实的取件出口

实板存档绑定的 Delta07 `BOOTX64.EFI` 是单独启动的 EFI 应用。构建产物的 SHA-256 为 `3918cbaea2559429a30bf8e78208b9df02c3a4a79ce4f1ea143e537a630dfcff`，与现场采集记录一致。应用启动后枚举已加载模块、采集 HII 和页面结构，再调用 `kvm_present` 显示二维码。采集端从画面还原 `hardware-log.txt`。这条实板验证过的出口只能交付它运行时采到的结构快照。

从原厂 0603 CAP 读回还可定位两个日志查看控件。`EventLogsSetupPage` 的 `View Smbios Event Log` 位于表单 `0x3E80`、问题 `0x3E81`。`ServerMgmtSetup` 的 `View System Event Log` 位于表单 `0x1F41`、问题 `0x1F72`。原厂资源中确有这些控件及口令错误提示模板，现有原厂事件记录仍未证明任何一页能给出本地认证成功时的实际角色和旧实例撤权顺序。

这两个查看页和现有二维码采集器都没有可供本次登录验证使用的已核实取件路径。当前无需上板采样。若维护方只能提供观测件，最小材料是一份 A5709 0603 本地 AMITSE 登录诊断构建及其取件说明。它须在第一次本地密码提示前开始记录，在 Setup 退出后仍能取回按发生顺序排列的角色、实例代号和结果，覆盖认证成功和旧实例失效。可以先用原厂 Security 页面完成登录段观测。

## 最少三个观察点

用维护方已有的 0603 只读诊断输出或由其核实的同版调用记录。从第一次本地认证前开始，持续至旧操作结束及下一次成功登录。先把板号、版本、实际加载的 AMITSE 摘要和每个观察点的产生组件绑定到采样清单。多个组件共用可排序的事件流，接收端在退出或重启前保留上一段。若缺页、起点太晚、顺序不可比或组件不匹配，该段判为证据不足。[原厂与审查件标识](validation.json)

| 观察点 | 观察时刻和结果 |
|---|---|
| 本地登录所有者 | 在交互登录已经接受的分支，观察**同一次认证**实际匹配的角色。成功时由所有者为这次登录分配代号。记录旧实例被撤销的时刻，以及可发生的注销、换人、同一人重登和下一次成功。失败尝试不生成成功实例。SetupEnter、SystemAccess 和独立的口令匹配服务不能填写这个字段。 |
| 原生 Setup 浏览器 | 记录最外层 Setup 进入与退出，以及原生 Security 选中 `0xFFD0`、离页、改选和表单刷新。用现有选择检查判断 HII 发布代次、页面或控件是否仍相同，对外只给出结果。这些事件用来确定是否一直处于同一次 Setup 访问。[选中项检查](../history-0603/observer-selection.patch) |
| 改密动作所有者 | 在打开框的 `no_management_enter` 和写入前最后一次 `no_management_valid`，记录登录所有者交付的角色、实例代号及允许或拒绝。两个位置均核对 Security 页面和选中项。若现有诊断覆盖变量调用，只统计该动作对 `AiTweakerPasswordW890V1` 的写入尝试。缺少此覆盖时记为“写入未观测”。原厂 0603 缺少私有 `0xFFD0`，有匹配诊断源时可先观察原厂登录和浏览器进退。现有审查件可观察该控件因身份未知被拒绝。真实管理员的写前观察须等身份提供者接通。[动作复核](../selection-cap-0603/management-login.patch) |

每条事件只保留三列 **角色、登录实例代号、结果**，按发生顺序排列。角色为 Administrator、User 或未知，实例只在同一采样内写作 L1、L2 等，未知填空。结果写明事件，例如“本地登录成功”“旧实例失效”“Setup 退出”“旧动作写前拒绝”。实例代号取自登录所有者的状态，打开菜单或分行整理记录都不能产生新实例。口令、按键、变量内容、地址和现场标识均不采集。对原厂事件的读取保持被动。

每次只观察一个待提交动作。写前先记该动作打开时绑定的实例，再记此刻由登录所有者确认的实例和复核结果。例如同一管理员重登后，前一行为 `Administrator | L1 | 原动作待复核`，后一行为 `Administrator | L2 | 旧动作拒绝`。这两行是预期格式，实测结论取自原始有序记录。

## 事件顺序与判定

| 待区分的情况 | 可以据以判定的顺序 |
|---|---|
| 允许会话内重认证 | 在完整的一次外层 Setup 访问中，依次观察到 L1 已登录、L1 失效、另一笔本地认证成功为 L2，中间没有外层退出。换 User 和同一 Administrator 重登分别观察。旧动作即使仍指向同一个控件，也须在下次可写回调前失效。 |
| 身份变化必须退出 Setup | 需要板级源码或受支持接口确认所有结束或替换本地身份的路径都经过该退出点。用连续采样核对 L1 在退出路径上先失效，此后旧动作不能写，下一次本地认证成功才产生 L2。有限次操作没有观察到会话内重登，只能说明这几次经过了退出。 |
| 动作授权 | 接入后，Administrator L1 打开该控件和写前复核均应获准。同页普通重绘可保持授权。同一 L1 离页、刷新或改选后，原动作被拒绝。换人、注销或同一管理员新登录 L2 后，旧动作同样被拒绝。User 及未知身份从打开起即拒绝。检查完整观察窗口内旧动作的写入数为零。若退出直接销毁动作，记录销毁及随后零写入，无需人为调用已销毁的回调。 |

可先做一次失败登录作对照，提示关闭后应没有“本地登录成功”记录。全程使用已有的本地操作。如果界面在对话框内无法换人，记录该限制，该次试验对其他路径保持待定。采样和检查均不主动提交改密。本地认证所有者交不出真实角色，或任一身份变化缺少旧实例先行失效的依据时，保留身份未知的拒绝结果。

## 密码回归与复现

ACE 1904 在 `CHANGING` 回调中调用 `manage_password`，已有凭据由 `ap_set_password` 核对旧密码，`persist_record` 写后读回。SE 的对应动作使用本板的 `0xFFD0` 和 `AiTweakerPasswordW890V1`，随后的 `CHANGED` 确认不产生第二次写入。[SE 回读调用关系](../selection-cap-0603/linked_paths.py)

本次复跑 14 个宿主场景。宿主提供身份、选中项、输入和变量服务。模拟 Administrator 的 A/B/B 只打开一次、写一次，128 字节逐字节读回相符后才出现 `Done.`。错 A、确认不符、Esc 均零写入且保留 A。明确拒写时发起一次写入尝试，读回 A 保持原样。注销、换人、同一管理员重登、改选及刷新均零写入。离页和离页重进的写前拒绝见既有所有者回归。[14 个场景](../selection-cap-0603/offline-review/validation.json) · [离页回归](../owner-0603/validation.json)

真实管理员放行须在接通本地登录接口后从新 CAP 复核。现有整包仍为离线审查件，原厂载荷签名校验失败，固件公钥证书校验通过。USB BIOS FlashBack 受理、退出整个 BIOS 重进和断电冷启动后拒 A、接受 B 由实板确认。[整包及恢复件](../selection-cap-0603/README.md)

在本地工程根目录运行。第一条 Python 命令核对两份 CAP 和归档接口，第二条以只读方式核对实板采样清单、图像和既有解码的逐页校验值。

```powershell
$py = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
$b = 'local/tracks/W890E-SAGE-SE'
$archive = 'local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip'
$review = "$b/selection-cap-0603/offline-review/A5709-0603-SECURITY-OFFLINE-REVIEW.CAP"
& $py -B "$b/login-owner-0603/check.py" "$b/recovery/0603/A5709.CAP" $review --archive $archive --check "$b/login-owner-0603/validation.json"
& $py -B "$b/login-owner-0603/check_capture.py" $archive
```
