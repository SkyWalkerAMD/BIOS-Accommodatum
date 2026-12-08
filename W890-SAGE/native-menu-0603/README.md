# A5710 0603 原生 Security 菜单

从 `aa36039bde5dbac59c741793e88a03de73be15af` 和 Pro WS W890-SAGE 原厂 0603 构建。在离线回放中，重建的 Setup 发布了含有 `0x70F2` 的 HII。原厂 AMITSE 在 Security 表单 `0x271D` 的 16 行中找到它，取得焦点，并把一次 Enter 交给同一 Setup 的 ConfigAccess。**当前断点是 Setup 的逐题处理函数登记。** 仅执行原厂登记时，`CHANGING` 返回 `EFI_UNSUPPORTED`，没有调用 `w890_security_action`。[构建回读](readback.json) · [选题和回调记录](selection.json)

## 菜单构建件

| 文件 | 用途 | 字节 | SHA-256 |
|---|---|---:|---|
| [A5710-0603-Setup.hii](A5710-0603-Setup.hii) | 原生 Setup 的完整 HII 包列表 | 1,743,323 | `9b004f26047f366d4291bb9527778457cd3c37d2bff44cbe8de55f359d8b1744` |
| [A5710-0603-AMITSESetupData.spf](A5710-0603-AMITSESetupData.spf) | 配套的完整 AMITSE 页面目录 | 981,208 | `a747572558f16477301ef31c05d47051bfb9c0b63932ed92da1354fa45bbbfe4` |
| [A5710-0603-Setup-menu.pe](A5710-0603-Setup-menu.pe) | 携带上述 HII 的 x64 Setup 模块，用于离线执行 | 2,101,248 | `80c000ca76dc878f3cb7c30e8fe0a19ac5d8efecaff257d1d394dde388cf512f` |

构建输入的 CAP SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。构建器核对原厂 Setup、AMITSE 和 AMITSESetupData 的摘要，调用已有的 `build_oem.py` 编译 `Security.vfrinc` 和含 `policy.c` 的库。从编译结果取出设置或更改动作及其 END，把它放在原厂 Security 表单的直接子级。原厂中文和英文包分别追加“设置或更改 Ai Tweaker 密码”和“Set or change Ai Tweaker password”，标题及帮助的 token 为 `0x13A6` 和 `0x13A7`。其余七个显示语言使用英文，私有语言包为这两个编号留空。重建的 OEM 库与原交付逐字节一致。Setup PE 的改动限于资源和相应的 PE 长度、文件偏移字段。[构建代码](build_menu.py) · [原有策略库](../oem-integration/README.md)

独立解析器从 PE 的命名资源重新取出整份 HII，与单独交付的文件逐字节比对。原厂 32,125 条 IFR 指令和每种语言原有的 5,029 个 token 位置均通过比对。Setup 的 HII 和页面目录各有且只有一个 `0x70F2`。它位于原有 15 个控件之后，控件类型为 27，已设置交互标志，无抑制条件和周期刷新。原厂 Administrator、User 仍为 `0x17`、`0x18`。解析器逐页核对全部 383 页、13,637 条原有控件记录，以及本 Setup 的 3,380 组 IFR 和条件引用。原厂目录配新 HII、原厂 PE 配新 HII、把新行的 IFR 引用错移两字节这三次对照均被拒绝。[独立解析器](verify_menu.py)

## 原厂组件执行到哪里

1. **Setup 发布。** 从交付 PE 加载 HII 资源。实际执行 Setup 安装 ConfigAccess 和调用 `NewPackageList` 的初始化代码，两者使用同一个驱动句柄，发布一次。随后执行本板发布后初始化表中调用逐题登记函数的三个原厂初始化器。[原厂发布回放](../oem-integration/check_factory_session.py) · [UEFI HII 数据库协议](https://uefi.org/specs/UEFI/2.11/34_HII_Protocols.html)
2. **AMITSE 选题。** 从交付 SPF 装入 Security 的全部 16 条描述。原厂查题例程读取页面目录和实际 IFR，返回从零计数的索引 15。原厂框架调用控件聚焦方法、解除其余控件的焦点并自行写入选中索引。键盘事件发给框架，由框架调用选中 ACTION 的原厂方法。原厂绘制方法在内存字符缓冲中绘出从交付 PE 取到的完整中文标题。回放提供 EFI 服务、加载后的句柄和指针、预分配的控件与框架、字形和键盘事件。此次没有启动完整 ASUS 浏览器。[选题回放](check_selection.py)
3. **Setup 分派。** 原厂 ConfigAccess.Callback 位于 Setup RVA `0x2264`。原厂编译表 871 项，三个逐题登记入口执行后动态表依次有 33、327、353 项。两张表中均没有 `0x70F2`。下表两次 Enter 分别在加入测试登记前后独立发送。[逐事件结果](selection.json)

| 登记来源 | 首次绘制 | 一次 Enter 的 CHANGING 返回时 | 随后的 CHANGED 返回时 | 两次普通重绘 |
|---|---:|---|---|---|
| 原厂初始化器 | 0 | 0，`EFI_UNSUPPORTED` | 0，`EFI_UNSUPPORTED` | — |
| 测试程序显式登记计数函数后 | 0 | 1，`EFI_SUCCESS` | 1，`EFI_SUCCESS` | 1、1，无回调 |

**下一步所需的最小材料**是 A5710 0603 Setup 的一个可构建的启动登记入口，或同一所有者支持的扩展接口声明及链接目标。它需要让 Setup 自己将 `0x70F2` 绑定到处理函数，并使用本次发布的 HII 句柄。收到后可以直接复用这里的菜单与计数回放，去掉测试程序的登记，再执行一次 Enter。

真实管理员查询、可取消的遮蔽输入、普通入口及左右页签调用 `w890_enter_page` 仍待板级接入。本次原生回放的独立凭据读、写均为零。已有 44 项库检查中，`test_owner.c` 提供登录角色和输入，确认 B 后，库在动作返回前写入并读回全部 128 字节，无需 F10。37 组 VM 回归和异板拒绝沿用原记录。实板退出重进、断电后拒 A 接受 B 仍待功能接入后验收。[改密与鉴权证据](../oem-integration/factory-session.md) · [VM 与板型检查](../oem-integration/results/vm01.json)

本目录交付离线菜单构建件。当前没有完整修改版 CAP 或 FlashBack 受理结果。原厂恢复件单独保存在本板工作目录的 `baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP`。[原厂封装与签名记录](../oem-integration/results/stock.json)

## 复现

在本机工程根目录执行下面的 PowerShell 命令。脚本在项目的 `.tmp-codex/W890-SAGE/reproduce-native-menu` 内构建两次、从两套最终文件独立回读并运行原厂选题回放，随后比对三件产物、两份报告及 `aa36039` 的计数和原厂会话回归。

```powershell
& "$env:USERPROFILE/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe" -B .\local\tracks\W890-SAGE\native-menu-0603\reproduce.py
```

独立公开检出使用下列命令。Python 3.11 或更高版本需要 pefile 2024.8.26、edk2-basetools 0.1.53、Unicorn 2.1.4 和 Capstone 5.0.7。可通过 `PYTHONPATH` 使用已安装的离线目录。工具为 Zig 0.14.1 和原板线固定摘要的 VfrCompile。[工具指纹](../oem-integration/README.md#复现)

```powershell
python -B .\W890-SAGE\native-menu-0603\reproduce.py --stock $stock --zig $zig --vfr $vfr --work $work
```
