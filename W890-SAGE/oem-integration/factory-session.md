# A5710 0603 原生 Security 改密与 Ai Tweaker 入口核查

ASUS Pro WS W890-SAGE（非 E、非 SE），从 `b5112da12b42cbdcad47fabdf5ff3c17c79cb803` 继续。最早的断点在 **Setup 所有者对新增 Security 动作的登记和分派**。在已填充的原厂注册链上，`0x70F2` 到达 Setup 的 `CHANGING` 回调后返回 `EFI_UNSUPPORTED`，没有调用 `w890_security_action`。Ai Tweaker 的普通入口和页签也未接入同一凭据。当前可交付原厂回放、库测试和审查件，尚无 FlashBack 实板测试候选 CAP。[原厂回放结果](results/factory-session.json) · [库测试结果](results/owner.json)

## 原厂 Security 如何处理一次操作

从本板原厂 CAP 提取 Setup、AMITSE 和 AMITSESetupData，执行原始 x64 指令。回放提供 EFI 服务、预分配的控件、键盘事件及原厂变量的空状态。实际运行了 Setup 安装 ConfigAccess 和发布 HII 包的代码，两个调用使用同一个驱动句柄。原厂表单集为 `7b59104a-c00d-4158-87ff-f04d6396a915`。后续 AMITSE 使用该 HII 句柄去查找接收回调的所有者。该模型没有建立 ASUS 登录会话，也没有启动完整浏览器。[可运行的回放](check_factory_session.py) · [UEFI HII 数据库协议](https://uefi.org/specs/UEFI/2.11/34_HII_Protocols.html)

| 原厂控件或对照 | 实际执行与结果 |
|---|---|
| 可见的 Administrator / User Password | Setup 的 IFR 和 AMITSESetupData 的 Security 页 `0x271D` 共同定义控件。AMITSE 给 `0x17/0x18` 绑定原有类型 13 回调。对空的原厂 User Password `0x18` 发 Enter，AMITSE 选择自己英文包中的 “Create New Password”，为弹框启用星号遮蔽。Esc 触发原厂取消函数，弹框返回 `EFI_UNSUPPORTED`，外层控件正常返回。该操作没有输入口令，没有发出 Setup `CHANGING`。回放略过图形布局、绘制和硬件键盘轮询。 |
| 隐藏的 Security ACTION `0x271E` | 该题在恒真抑制条件内。直接对其动作控件分派时，AMITSE 通过 HII Database、驱动句柄和 ConfigAccess 调用 Setup。Setup 的 `Callback` 收到 `CHANGING`，其原厂处理函数查询 `AMITSESetup`，将两个原厂状态文字更新为 “Not Installed”，再返回 AMITSE。它处理的是两项密码的状态显示。 |
| 登记链的正对照 | 从 Setup 的发布后初始化表选出直接调用逐题登记函数的三个原厂初始化器，按表中顺序执行。硬件监控数据夹具提供 33 个空传感器描述。运行后双向链表依次有 33、327、353 项。另将非 Security 的原厂 `ONE_OF 0x2759` 交给 AMITSE 的 `CHANGING` 分派，进入该链中实际登记的处理函数，在改动设置前停止。 |
| 新动作 `0x70F2` | 本题仅存在于独立审查 HII。在单独构造的输入控件上引用这条 IFR，走与隐藏 ACTION 相同的原厂分派。Setup 编译期的 871 项没有本题，原厂回调又实际遍历了 353 个动态条目，最后返回 `EFI_UNSUPPORTED`、`ActionRequest=NONE`。未查询或写入凭据，未弹出改密框。原厂 HII 资源及原厂菜单目录都保持原始字节。 |

原厂 Setup PE 没有导出目录。在其代码段中找到对逐题登记函数的三个直接调用，映像重定位中没有指向该函数的指针。标准 HII 提供表单发布、驱动句柄查询和 ConfigAccess 回调约定。该约定的参数不携带已登录的 ASUS 角色。单独发布一个具有相同题号的表单，也不会给原厂所有者登记处理函数。核过的八个输入目录和递归归档含 35,931 个普通文件、33,408 个成员，未找到匹配的板级构建描述。华硕 0603 支持页提供更新包，AMI 公布的是通用 Aptio 开发工具。在这些材料中没有找到 A5710 0603 可用的 Security 所有者扩展示例。[输入清单](../platform-inputs/archive-inventory.json) · [UEFI ConfigAccess 回调](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html) · [华硕本板支持页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [AMI Aptio V](https://www.ami.com/products/aptio-v/)

## A 改 B 后，谁读取 B

| 路径 | 已执行的部分 | 尚缺的原生调用 |
|---|---|---|
| 原厂 Security → 改密 | 已执行上述原厂发布、控件绑定和 `CHANGING` 分派。也在可见 User 控件上执行了原厂遮蔽与取消。 | 原厂所有者尚未调用 `w890_security_action`。独立密码的 A、B、确认 B 三次输入没有经过原厂弹框，实际登录角色也尚未交给策略。原厂的密码已设置状态不能用作当前登录权限。 |
| 测试所有者 → 改密 → OVMF | `test_owner.c::action` 发起策略调用，`current_role` 提供角色，`dialog` 提供三次输入。库核对 A 和两次 B，调用实际 OVMF SetVariable，随后读回。另一次独立 GetVariable 比对全部 128 字节。在测试所有者内，**确认 B 后、动作返回前即生效，无需 F10**。 | 还需将上述三个夹具调用接到本板所有者。库所用变量为 `W890SageAiTweakerCredential`，GUID 为 `f8cc3901-9791-5bd2-b99b-12f68c6b2168`，属性为 NV 和 BOOTSERVICE_ACCESS。 |
| 原厂 Ai Tweaker → 鉴权 | 执行原厂根页面 Q3 的普通 REF 和原厂页签回调。两条路径都将当前页面设为索引 6、表单 `0x2713`。截至选页写入，没有 EFI 服务调用。原厂 Setup、AMITSE 和页面数据均未找到该独立变量名或 GUID。 | 尚未找到可让 `w890_enter_page` 在显示目标页前作出准入决定的板级接口。此次观测止于选页，后续绘制和整机登录未运行。 |
| 测试所有者 → 重开或冷启动 → 鉴权 | 测试所有者结束整个会话，建立新策略实例并提供新 HII 句柄。库重新读取同一变量，旧句柄被拒，A 被拒，B 获准时再次读取该变量。另一独立 OVMF 进程在根页拒 A，重新提示并读取凭据后在同一根页放行 B。离开子树后直接访问子页，也须再次输入 B。 | 真正退出 ASUS Setup 重进，以及切断本板电源后的验证，由板主在原生接入和 FlashBack 更新后进行。 |

原有 40 项库检查在基线单独通过，新增三项核对重开后的凭据、拒 A 和放行 B，第四项核对冷启动后的根页放行 B。扩展套件共 44 项，使用三个 OVMF 进程。已有 A 时，错旧密、两次 B 不同、中途取消和明确拒写四例均保持原记录，随后仍接受 A、拒绝 B。既有两份 VM EFI 的 37 组回归再次在七次冷启动中通过。本板原厂 ZIP/CAP 通过板型检查，同版等长 W890E-SAGE SE CAP 被拒绝。[44 项库检查](results/owner.json) · [37 组回归和板型检查](results/vm01.json) · [逐项改密结果](password-change.md)

## 解除第一个断点的一份材料

请提供 **A5710 0603 对应的、可构建的原厂 Security ACTION 扩展示例**。用于验证的最小示例只需在原厂 `0x271D` 增加一个可见按钮，并由同一 Setup 所有者把该题的 `CHANGING` 送到示例函数。示例应含生成对应 AMITSE 菜单项和登记处理函数所用的工程片段。有了它，就可以用现有 `0x70F2` 和库替换示例动作。后续还要验证当前会话角色、独立口令的原生输入接口，以及 Ai Tweaker 选页前的鉴权调用。W790-ACE 的 candidate06 使用自身提供者、会话判断、题号和变量，其会话归属不能证明 W890 的管理员身份。[现有 W890 集成接口](policy.h) · [W790-ACE 对照](password-change.md#w790-ace-的做法和本板所需材料)

本轮更新入口限定为 USB BIOS FlashBack。原厂 ZIP 中 BIOSRenamer 对原件产出 `A5710.CAP`，文件内容一致。离线复核通过原厂 0603 的两级 RSA-PSS 签名，签名覆盖含 Setup 的卷，单比特变更对照使原签名失效。FlashBack 控制器对定制镜像的实际受理仍待上板。原生菜单及两端调用尚未集成，没有修改 CAP 可供验签或交给控制器。重建的 OEM 库（24,210 字节）及独立中英文 HII（1,292 字节）均与基线逐字节一致，供集成审查。原厂恢复 ZIP 单独保存在板线的 `baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP`。[原厂封装复核](results/stock.json) · [审查件摘要](SHA256SUMS.txt)

## 复现

按 OEM 说明设置 `$py`、`$src`、`$stock`、`$zig`、`$qemu` 和 F 盘下的 `$work`、临时目录。回放使用 pefile 2024.8.26、Capstone 5.0.7、Unicorn 2.1.4 和 edk2-basetools 0.1.53。[环境与工具](README.md#复现)

```powershell
& $py -B "$src/check_factory_session.py" --stock $stock --review-package "$src/W890-SAGE-0603-Security-review.hii" --report "$work/factory-session.json"
& $py -B "$src/check_owner.py" --stock $stock --zig $zig --library "$src/W890-SAGE-0603-AiTweaker-OEM.lib" --qemu "$qemu/qemu-system-x86_64.exe" --code "$qemu/share/edk2-x86_64-code.fd" --vars-template "$qemu/share/edk2-i386-vars.fd" --work "$work/owner"
```
