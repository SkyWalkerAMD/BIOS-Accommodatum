# ASUS Pro WS W790E-SAGE SE 1904 NATIVE12 · 原生 Security 改密 A → B

**实板待验。** 基线为 `5d6b995`。本轮重跑原厂 BDS，测试程序启动 BDS，宿主只发送 F2。QEMU 的 `MSR_RAPL_POWER_UNIT` 读数为零，原厂 Setup 在 `+0x36ec` 触发除法异常，未到达密码动作回调。此次运行的结果文件与基线逐字节相同。本轮 ASUS 浏览器发起改密的次数为零。[BDS 运行记录](../platform-1904/evidence/mixed-max.json)

## 从管理员按键到变量写入

| 核对项 | 本板的证据 |
| --- | --- |
| 谁发起改密 | 已有 HII 测试由测试程序调用原厂 Setup 安装例程，镜像中的 Provider 在同一 Security 表单 `0x271e` 加入动作 `0xffe0`。原厂 Setup 的 ConfigAccess 确实拒绝了会话外的触发。实板要由以 Administrator 身份进入 BIOS 的操作者在 **Security → Ai Tweaker Password** 按 Enter，由 AMITSE 分派回调。管理员身份及这次按键均待实证。[同句柄观测](../platform-1904/evidence/menu-update.json) |
| 谁接收输入 | W790-ACE candidate06 的 `config_callback` 与本板的 `gate_callback` 均在有归属的浏览器会话中处理 `CHANGING`。本板调用 `Provider.Manage(0)`，提示当前密码、新密码、确认新密码。随后的 `CHANGED` 不再写入。按 ACE 构建清单校验输入文件后对照，两个板型的 `manage_password` 和 `ap_set_password` 在忽略空行与行尾后逐行相同。[本板冻结源码](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/5d6b995590c257fa824210e8d60eaedd77458530/W790E-SAGE-SE/validation-20261208/persistence/native12-source.zip) |
| 何时提交 | 两次新密码一致后，`ap_set_password` 验证当前密码。Provider 确认原记录、写入 `AiTweakerPassword1904` 并逐字节读回 128 字节。全部成功后更新内存记录、撤销本次授权，并显示 `Done.`。两次新密码不一致或输入时按 Esc 都在写入前退出。明确拒写且读回原记录时，原密码继续有效。若写后状态无法确定，Provider 进入故障锁定。[完整审查镜像的组件及指令读回](../native-path-1904/evidence/bindings.json) |

ACE 入口取自 `ace_menu_diagnosis/candidate06-menu/hii.c`，核心取自 `lock_1904/core/password_core.c`。对照的交互源码 `ui.c` 与 candidate06 的 `build.json` 所列 SHA-256 一致，为 `504d0fc9bb3798a6f85df9f3943de8fc6a5c8ed775b808287e79cf5a18c0768c`。

本轮沿用四次冷启动的 **238 项**（40＋102＋42＋54），已复核原有四份日志及关机后的 VARS。第 1 次由测试程序直接调用冻结的交互代码改 A 为 B，并检查第 2 代已写入、会话授权已撤销。第 2 次由测试程序验证 A 被拒，在 B 已生效时测错旧密、Esc、明确拒写，每次核对原记录仍一致，随后验证 B 有效。两次新密码不一致仅核对了写入前的代码分支。这四轮使用 OVMF 变量服务。[回归记录](regression/result.json) · [关机后变量记录](regression/vars.json) · [测试程序](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/5d6b995590c257fa824210e8d60eaedd77458530/W790E-SAGE-SE/validation-20261208/persistence/lifecycle.c)

## 实板记录

记录实际使用的 CAP 整包 SHA-256。FlashBack 受理并启动后，由实板操作者以原厂 Administrator 身份进入 BIOS。A 表示已登记的独立密码，B 表示另一个有效的新密码。下表按顺序填写。每次验证口令均从已上锁的 Ai Tweaker 入口发起。上一次已获放行时，先退出整个 BIOS 再进入。口令只记 A/B 和结果。

| 顺序 | 管理员在 ASUS 浏览器中的操作 | 应观察到的结果 | 实板结果 |
| --- | --- | --- | --- |
| 1 | 改密前核对起始状态 | B 被拒，A 有效 | 待验 |
| 2 | 当前密码填 B，新密码与确认均填 B | 拒绝改密。B 被拒，A 仍有效 | 待验 |
| 3 | 当前填 A，新密码填 B，确认填 A | 提示两次输入不一致。B 被拒，A 仍有效 | 待验 |
| 4 | 分别在当前密码、新密码和确认提示处按 Esc | 每次均取消。B 被拒，A 仍有效 | 待验 |
| 5 | 如观察到密码动作自身明确拒写，记录当次结果 | B 被拒，A 仍有效。只有通用错误时记“原因未明” | 待观察 |
| 6 | 在 Security 的改密动作中输入当前 A，输入并确认 B | 动作显示 `Done.` | 待验 |
| 7 | 退出整个 BIOS 会话，重新进入并打开 Ai Tweaker | 要求重新认证。A 被拒，B 有效 | 待验 |
| 8 | 正常关机、彻底断电后再开机，重新进入 BIOS 和 Ai Tweaker | 再次要求认证。A 被拒，B 有效 | 待验 |

如果第 6 项成功后普通设置的 F10 保存报错，单列“改密成功／F10 保存失败”，再填第 7、8 项的 A/B 结果。本次 [FlashBack 实板测试候选](../flashback-1904/README.md) 的 64 MiB 正文 SHA-256 为 `5820ff4c3ea10afc3aea68552477e0c2cb15d420959f0dcef21b9f955e93229b`。[正文、组件与两层签名的基线记录](build-result.json) · [原有一页实板验收表](../native-path-1904/1904-board-acceptance.pdf)
