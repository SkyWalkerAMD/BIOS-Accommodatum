# ASUS Pro WS W890-SAGE 0603 原生 Security 子页

本版为 A5710 完整离线审查镜像。原生 Security 子页与真实回调已经接通。最终 CAP 中的驱动在查询已认证管理员时返回 `EFI_ACCESS_DENIED`，原厂普通入口和页签仍可直接进入 Ai Tweaker。目前没有可用手动设密、改密及入口鉴权的 USB BIOS FlashBack 测试候选。

| 文件 | 用途 | 字节 | SHA-256 |
|---|---|---:|---|
| [子页离线审查 CAP](A5710-0603-SUBPAGE-OFFLINE-REVIEW.CAP) | 从原厂 0603 构建，供解包和原厂组件回放 | 67,112,960 | `7fb47a0896fa26aa8d013ddf81cd369573f328fa825924e991c96b4436b1f24c` |
| [原厂 0603 ZIP](https://dlcdnets.asus.com/pub/ASUS/mb/BIOS/Pro-WS-W890-SAGE-ASUS-0603.ZIP) | 恢复件与原厂 BIOSRenamer | 19,883,441 | `4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346` |
| ZIP 内的原厂 CAP | BIOSRenamer 实际生成 `A5710.CAP`，本地另存于本板 `baseline/recovery/A5710.CAP` | 67,112,960 | `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e` |

两份 CAP 的 4096 字节封装头逐字节一致。OpenSSL 对原厂发布密钥和原厂固件载荷均验签通过，对修改后的固件载荷验签失败。文件名已用本板原包中的 BIOSRenamer 实测。板载控制器是否受理本次修改、开机及实板持久性均未经测试。[验签与恢复记录](recovery.md) · [华硕本板说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE)

## 最终整包回读

UEFIExtract NE A75 重新提取 Setup、AMITSESetupData、AMITSE 和子页驱动。另一份固件卷解析器独立读取完整 DXE FFS 和物理布局。两种解析结果一致。内层 497 个 FFS 中 495 个逐字节相同，文件顺序一致。Setup 和 AMITSESetupData 使用本板新的配套资源。原厂 AMITSE 的 PE 逐字节相同。新驱动在外层 FV 原本空闲的位置，DEPEX 同时要求 HII Database 和 HII String。[完整回读及组件摘要](capsule-readback.json)

| 回读对象 | 实际观察 |
|---|---|
| 原厂跨表单导航 | Advanced 的 `0x056B` 指向 NVMe 表单集的 `0x0001`。原厂 NVMe 组件发布 HII 后，Enter 从目录 33 到 80，Esc 返回 33。省去目标发布时，同一次 Enter 留在原页。 |
| Security 入口与所有者 | 表单 `0x271D` 保留 15 个原厂控件，新增唯一 REF3 `0x70F2`。子页 FFS `aa0c22a7-52bb-4d69-8eef-f5f79e3e7c20` 入口自行安装 ConfigAccess 并发布 HII。原厂 AMITSE 解析目标为目录 383、表单 `0x7001`。Esc 返回 Security。 |
| 一次选题 | 诊断计数 EFI 单独回放。进入、一次 Enter、两次重绘的计数依次为 0、1、1、1。CHANGING 和 CHANGED 的计数均为 1。实际整包内的 DXE 绑定同一动作 `0x70F4`，进入 `w890_security_action` 后观察到角色服务指针为空，返回拒绝，变量写入为零。 |
| 状态与原厂密码 | 凭据不存在或已授权清除时显示“未设置”，有效旧记录显示“已设置”，读取故障、截短和坏记录显示“状态不可用”。回读覆盖父页九种语言以及子页中、英文。原厂 `0x17`、`0x18` 仍各接收一次 Enter，星号输入及 Esc 正常。F10 到达原厂保存处理入口，回放停在写入前。 |

回放执行提取件的机器码。宿主提供 EFI 服务、已发布 HII 与目录的关联、页面和控件运行时结构以及输入。目标页由原厂解析，处理函数由 DXE 发布。完整 ASUS 浏览器的整机启动及控制器更新尚无执行记录。[原厂运行轨迹](navigation.json) · [独立菜单解析](resources.json) · [状态测试](status.json) · [原厂密码与 F10](stock-controls.json)

用旧版 A5710 库实际生成有效的 128 字节 A 记录后，来自整包的子页驱动启动时读取该变量两次，原生 Security 标题回读为“Ai Tweaker 密码 [已设置]”。随后从普通入口、左右页签及离开重进实际执行八次换页，换页期间独立凭据读取为零，AMITSE 均放行，记录逐字节保持。这是该整包的功能缺口。[带现有 A 的最终 CAP 页签回放](tabs.json)

## 密码操作的已验证范围

测试所有者调用实际策略库，角色、遮蔽输入及页面事件由测试端提供，OVMF 提供真实变量服务。两份专属可写 VARS 各跑四次冷启动。一组从空白变量区开始，另一组由固定提交 `4afb670` 的旧库首次登记 A。空白时免密进入，手动登记 A 后重进验证 A，改成 B 后重开会话和下一次启动都拒绝 A、接受 B。凭 B 清除后，下一次启动恢复免密。成功确认调用一次 SetVariable，紧接着完整回读比对 128 字节，生效时机在对话框确认时，早于 F10。[OVMF 逐次启动及 pflash 回读](persistence.json)

普通 User、身份不明、操作中身份失效、错 A、两次新值不一致、三个对话框分别 Esc 或变量明确拒写时，A 均继续有效。并发首次登记、错误属性及读取故障不会被当成空白。发生“服务报错但底层实际已改写”时，库报告凭据故障，重新读取后以持久化的实际记录为准。原有 44 项库检查、37 组 VM 回归和异板拒绝沿用既有记录。本次还重新构建并比对旧库、旧 HII，重新执行了异板、异版本、篡改与菜单错配拒绝。[事务与误报测试](store.json) · [空白与竞态](empty.json) · [归属与身份撤销](ownership.json) · [旧目标回归](legacy-regression.json) · [输入拒绝](board-inputs.json)

## 可转交固件维护方

请提供适用于 **A5710 0603** 的 ASUS Setup/AMITSE 集成目标或受支持的扩展声明及其链接实现。已核对 Setup FFS `899407d7-99fe-43d8-9a21-79ec328cac21`，AMITSE FFS `b1da0adf-4f77-4070-a88e-bffe1c60529a`。目前需要这个目标提供以下两处调用。

1. 从控制台当前已认证的 Setup 登录会话获取 Administrator/User/未知及会话有效性。子页须可在打开密码输入和写入前重新查询。原厂 AMITSE 能在没人登录时创建 `SystemAccess`，其菜单权限值无法证明当前登录角色。[角色核查和首个验收步骤](role-evidence.md)
2. 在显示目标页之前，向同一凭据策略提供实际源、目标表单集和页号，并允许拒绝换页。该回调须覆盖普通 REF、左右页签和退出重入。原厂浏览器的换页检查目前只调用默认放行处理函数。自有子页的 ConfigAccess 只接收本页的事件。[页级调用与所需接口](page-guard.md) · [原厂页签实测](tabs.json)

原厂 interactive PASSWORD 已实测会打开可取消的星号输入，依次请求当前密码、新密码和确认。取消或确认不符时，浏览器可能再次发送原 A。接上子页的分阶段输入适配时应把此事件作为零写操作。此项已有本板控件的正反例，本包子页的 ACTION 仍停在管理员检查。[原厂输入协议回放](dialog-evidence.md) · [逐次输入记录](masked-input.json)

收到材料后的首个验收是以实际 User、Administrator 和已退出会话各选一次本页动作，核查真实角色、返回码和写入次数。随后从空白变量区验证默认免密 → 设置 A → 离开重进验证 A → 改 B → 退出 BIOS 重进及断电重启拒 A、接受 B。普通入口和左右两个方向的页签分别执行，最后用 B 清除，再核对原厂两个密码、Esc 和 F10。

## 复现

在私有工程根目录运行以下命令。它从原厂 0603 重建上版菜单及本版组件、封装整包，再用独立提取件解析菜单并执行原厂分派。每次复现使用 F 盘项目下的独立工作目录。

```powershell
python -B .\local\tracks\W890-SAGE\subpage-0603\reproduce.py
```

公开仓库从根目录运行下式，并为变量指定原厂 ZIP、Zig 0.14.1、VfrCompile、UEFIExtract NE A75 ZIP 和项目缓存的实际位置。Python 依赖包括 pefile、Capstone 和 Unicorn，工具摘要由相关构建器核查。[复现入口](reproduce.py) · [组件和证据摘要](SHA256SUMS.txt)

```powershell
python -B .\W890-SAGE\subpage-0603\reproduce.py --stock $stock --zig $zig --vfr $vfr --extractor-zip $extractorZip --work $work
```
