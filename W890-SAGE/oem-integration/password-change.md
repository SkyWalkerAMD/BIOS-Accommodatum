# A5710 0603 · 已有 Ai Tweaker 密码的更改

本页记录从 `ffb7c115358e619dfa603b870275c2511519183f` 到 `b5112da` 的 ASUS Pro WS W890-SAGE 0603（非 E、非 SE）改密测试及中英文 HII 审查包。后续已在原厂注册链填入 353 项，运行了原厂可见 User 密码控件，并补测了完整测试会话重开。当前 FlashBack 候选的状态见后续核查。[最新原厂回放与最小材料](factory-session.md)

## Security 的回调由谁发起

| 环节 | 本板 0603 的结果 |
|---|---|
| 原厂浏览器发送 | AMITSE 在交互式 ACTION 的输入处理里，用问题所属的 HII 句柄向 HII Database 取得驱动句柄，用 Boot Services 获取对应的 `EFI_HII_CONFIG_ACCESS_PROTOCOL`，再调用其 `Callback`。实际收到的动作是 `EFI_BROWSER_ACTION_CHANGING`。 |
| 原厂 Setup 接收 | Setup 将 ConfigAccess 安装到驱动句柄，再用同一句柄发布 HII 包。ConfigAccess 的回调入口在本版 Setup PE 的 RVA `0x2264`。原厂 Security 表单为 `0x271D`，表单集为 `7b59104a-c00d-4158-87ff-f04d6396a915`。固件每次启动时分配 HII 句柄。 |
| 实际分派 | 从原厂 CAP 取出两个未经修改的 PE，回放从 ACTION 选中后的指令。原厂隐藏对照题 `0x271E` 命中其原有处理函数，在函数入口停止。用单独编译的审查 ACTION `0x70F2` 做相同调用，Setup 返回 `EFI_UNSUPPORTED`，`ActionRequest=NONE`。原厂 IFR、AMITSE Security 控件、871 个编译期回调条目，以及三个内建注册点的 353 个不同候选号中均未找到该动作。 |
| 尚缺的调用 | 本板 Setup 所有者须在自己的 Security 处理程序中，将有来源的页面、动作和题号交给 `w890_security_action`。还需将 `is_administrator` 绑定到当前原厂已认证的登录角色，将 `read_masked` 绑定到可取消的原生输入框。 |
| OVMF 如何运行策略 | `test_owner.c::action` 直接调用上述函数，`page` 使用夹具句柄，`current_role` 和 `dialog` 分别提供角色和输入。策略、密码核心和变量适配器来自交付的库，RNG、GetVariable、SetVariable 来自 OVMF。原厂 `0x17/0x18` 继续由原有处理者接收，策略测试确认这两题未被认领。 |

该次指令回放使用隔离的句柄查询和内存服务，动态注册链从原厂代码初始化的空链开始，覆盖选中 ACTION 后的分派。基线的两次回放与 40 项 OVMF 库检查分别记录。[原厂分派与资源回读](results/security-dispatch.json) · [基线 40 项库检查](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/b5112da12b42cbdcad47fabdf5ff3c17c79cb803/W890-SAGE/oem-integration/results/owner.json) · [UEFI ConfigAccess 回调约定](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html)

## 从 A 改为 B

每个用例都从 Security 页及同一份已启用的第一代 A 记录开始。动作返回后，夹具绕过观察器，直接用 OVMF GetVariable 读本板变量，核对属性和全部 128 字节，再从锁定状态分别验证两个口令。测试口令、盐和验证值均不随报告发布。

| 操作 | 动作返回 | SetVariable | 回读及重新进入 |
|---|---|---|---|
| 输入错误的旧密码，随后两次输入 B | `AP_DENIED` | 0 次 | 原记录逐字节一致，拒绝 B，接受 A |
| 输入 A，两次新密码不一致 | `AP_BAD_ARGUMENT` | 0 次 | 原记录逐字节一致，拒绝 B，接受 A |
| 输入 A，在新密码框取消 | `AP_CANCELLED` | 0 次 | 原记录逐字节一致，拒绝 B，接受 A |
| 输入 A、B、B，变量服务明确拒写 | `AP_STORAGE_FAILED` | 1 次，OVMF 返回 `EFI_INVALID_PARAMETER` | 库在写后读回原记录，独立 GetVariable 一致，拒绝 B，接受 A |
| 已登录角色为 User，或在确认 B 时撤销管理员身份 | `AP_DENIED` | 均为 0 次 | User 不弹窗，撤权用例在提交前第二次查角色，两例均保留 A |
| 管理员输入 A、B、B | `AP_OK` | 1 次，`EFI_SUCCESS` | 库写后读回与候选记录一致，独立 GetVariable 一致，当次重新进入即拒绝 A、接受 B |

成功发生在**确认 B 后、改密动作返回前**。凭据独立写入 `W890SageAiTweakerCredential`，GUID 为 `f8cc3901-9791-5bd2-b99b-12f68c6b2168`，属性为 `NV | BOOTSERVICE_ACCESS`。未按 F10 即已生效。第一进程退出后，宿主直接读取 pflash 并用 B 复算第二代凭据。第二个独立 OVMF 进程重验 A 被拒、B 放行，再授权清除。第三次冷启动确认清除生效。原厂正常菜单的 F10 和 Esc 仍由 ASUS 浏览器处理。

拒写测试只对夹具管理的这一次凭据写入，将库传来的有效属性 3 改为缺少 BOOTSERVICE_ACCESS 的属性 4，让 OVMF 实际返回错误。未改动固件的运行时服务表。两份既有 VM EFI 另从空白 VARS 重跑七次冷启动，37 组通过。原厂 W890-SAGE ZIP/CAP 均通过，W890E-SAGE SE CAP 被拒绝。[夹具与逐项断言](test_owner.c) · [原有 VM 与板型测试](results/vm01.json)

## W790-ACE 的做法和本板所需材料

W790-ACE candidate06 的 `hii.c::config_callback` 在 CHANGING 检查浏览器会话归属，再调用 `manage_password(false)`。它读取当前密码、新密码和确认值。核心 `ap_set_password` 验证当前 A，`services.c::persist_record` 对 ACE 自己的变量执行写前检查、SetVariable 和写后回读。ACE 的 Security 是 `0x271E`，其管理题号是 `0xFFE0/0xFFE1`，变量是 `AiTweakerPassword1904`。该版本依赖 ACE 的 Setup 提供者和运行中回调布局，`platform_session_owned()` 检查的是活动浏览器会话，不能作为 W890 的已认证管理员身份。

向华硕索取的最小集成件是 **A5710 0603 原厂 Security ACTION 的可构建示例或对应的 Setup 所有者工程片段**。它需要展示如何在本板的 HII 与 AMITSE 菜单中登记 `0x70F2`、从所属回调取得当前 Security 页面和实际登录角色，并调用原生遮蔽输入框。已有 `Security.vfrinc`、中英文字符串、密码核心与变量写回实现可直接交给厂商。若由厂商代集成，提供受支持入口可接收的已签 CAP，以及将菜单和库对应到最终组件的构建清单即可。

要自行产出可刷件，还需要该板受信的厂商签署服务，或厂商确认板上接受的工程更新流程。0603 原厂 CAP 的签名覆盖 Setup 所在固件卷，单比特变更后原签名校验失败。`A5710.CAP` 是 FlashBack 文件名。原厂 BIOSRenamer 只改变文件名。尚未运行该板的 FlashBack 控制器或 EZ Flash 更新器，二者对定制 CAP 的接受条件仍需厂商确认。[原厂封装验签](results/stock.json) · [华硕本板下载页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE)

## 交付与复现

独立 HII 包为 1,292 字节，SHA-256 为 `3743623ea7cd4c9b7e5672af397451547d6dacdcb06b5eff1851187bdf32d1d6`。回读包含一个审查表单包、`en-US` 和原厂使用的 `zh-chs` 两个字符串包及 END。两个菜单题和八组中英文文字已回读，其中简体中文动作名为“设置或更改 Ai Tweaker 密码”。审查表单集有独立 GUID。此 HII 仅供 OEM 资源核对，不可刷写。[HII 审查包](W890-SAGE-0603-Security-review.hii) · [原生库和构建摘要](results/build.json)

在工程根目录按主说明设置 `$py`、`$src`、`$stock`、`$zig`、`$vfr`、`$qemu` 和 F 盘的 `$work`、临时目录。原厂调用回放使用 Python 的 pefile 2024.8.26、Unicorn 2.1.4 和 TianoCore edk2-basetools 0.1.53。可通过 `PYTHONPATH` 指向三个模块的离线目录。[环境与构建工具](README.md#复现)

```powershell
& $py -B "$src/build_oem.py" --stock $stock --zig $zig --vfr $vfr --work "$work/build"
& $py -B "$src/check_security_dispatch.py" --stock $stock --review-ifr "$work/build/ReviewForm.hpk" --review-package "$work/W890-SAGE-0603-Security-review.hii" --report "$work/dispatch.json"
& $py -B "$src/check_owner.py" --stock $stock --zig $zig --library "$work/build/W890-SAGE-0603-AiTweaker-OEM.lib" --work "$work/owner" --qemu "$qemu/qemu-system-x86_64.exe" --code "$qemu/share/edk2-x86_64-code.fd" --vars-template "$qemu/share/edk2-i386-vars.fd"
```

拿到合格 CAP 后，实板先用原厂 User 登录检查不能改密，再用原厂 Administrator 登录，从 Security 输入 A、B、B。确认后先不按 F10，退出并重新进入 Ai Tweaker，检查 A 被拒、B 放行。退出后再次进入应重锁。放弃普通设置并断电冷启动，再验 A/B 和两种原厂登录。最后用 F10 保存一个可回读的普通设置，检查保存后 B 仍有效，再以 B 授权清除独立密码。
