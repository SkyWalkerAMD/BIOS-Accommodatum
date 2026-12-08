# ASUS Pro WS W890E-SAGE SE 0603 原厂页面与权限接口核对

0603 的原厂 Setup 镜像提供根菜单、Main、Security 和 Ai Tweaker 的 HII 声明。根菜单到 Ai Tweaker 的引用没有设置回调标志。本板现有源码与接口资料尚不能确认由哪个原厂组件提供当前会话的管理权限，也未给出能在原厂浏览器呈现页面或分派输入前决定是否放行的接口。原厂 Setup 和 AMITSE 的 PE 身份、HII 表单声明均可由同一份 CAP 重放。[原厂静态读回](stock-interface.json)

| 所需输入 | 目前可归因的组件 | 确认程度 |
| --- | --- | --- |
| 当前活动页面 | Setup HII 声明页号，基线测试程序选择当前页 | 原厂页号已核对，原生当前页查询接口待证 |
| 当前会话管理权限 | Setup HII 声明身份文本，基线测试程序提供权限标志 | 原厂文本已核对，平台认证结果的读取接口待证 |
| 离页、普通重绘、绘制与输入的次序 | 基线测试程序显式调用菜单适配器 | 原生浏览器事件源及先后次序待证 |
| 表单包更新 | OVMF HII Database 向注册者通知目标 HII handle | 基线来宾服务已验证，原厂浏览器对更新的处理待证 |

## 复现静态读回

在包含本文件的目录用 Python 3 执行。参数可以是原厂 CAP，也可以是只含一份同名 CAP 的 ZIP。脚本使用本板基线目录中的 `verify-stock.py`，验证整份 CAP 和两个 PE 的 SHA-256 后解析表单。需要原厂 0603 输入，无需私有研究档案。

```powershell
python -B .\inspect_forms.py X:\stock\Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP --check .\stock-interface.json
```

成功输出为 `PASS stock 0603 navigation, role labels, platform controls and Ai Tweaker setting`。省略 `--check` 可在标准输出取得读回的 JSON。校验的是原厂镜像中的声明，原厂浏览器运行状态应另取自来宾日志。

## 当前页面和首次显示

| 原厂来源表单 | 问题 ID | 跳往表单 | 引用的问题标志 |
| --- | --- | --- | --- |
| 根菜单 `0x2710` | `0x0003` | Ai Tweaker `0x2713` | `0x00` |
| Main `0x2712` | `0x0012` | Security `0x271d` | `0x00` |

标准 `ConfigAccess.Callback` 接收操作、问题 ID、类型、值与请求。原厂这两条引用均未声明 `EFI_IFR_FLAG_CALLBACK`。规范对带回调的跨页引用规定，`CHANGING` 返回 `EFI_SUCCESS` 或 `EFI_UNSUPPORTED` 均可继续，其他错误可拒绝该引用。`SendForm` 的 `FormId` 指定首个页面，浏览器还可自行提供其他导航方式。因此，处理其中一个引用无法证明标签切换、回退或直接打开表单时也经过了相同授权。[UEFI 2.11 §35.5.4、§35.6](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html)

## 平台管理权限与原厂密码

Main 上的 `Access Level` 由两条有 `SUPPRESS_IF` 条件的文本声明分别显示 `Administrator` 和 `User`。原厂菜单启动后，屏幕文本可供操作员核对会话身份。整个 Setup Forms 包的 `EFI_IFR_SECURITY` 计数为零，该包没有以这种标准表达式查询某个权限 GUID 的实例。新控件要决定是否允许登记，仍需要取得同一原厂会话经平台验证的管理权限及其有效期。[UEFI 2.11 §33.3.8.3.65](https://uefi.org/specs/UEFI/2.11/33_Human_Interface_Infrastructure.html)

| Security 控件 | 问题 ID | 类型 | 回调标志 | 外层条件 |
| --- | --- | --- | --- | --- |
| Administrator Password | `0x271e` | ACTION | 有 | 三层 SUPPRESS_IF |
| User Password | `0x271f` | ACTION | 有 | 两层 SUPPRESS_IF |
| Administrator Password | `0x0017` | PASSWORD | 无 | GRAY_OUT_IF |
| User Password | `0x0018` | PASSWORD | 无 | 无 |

这些声明给出了原生回归的控件身份。登记、改密、清除和取消平台 Administrator/User 凭据的结果，应由原厂 Security 回显、随后的登录及权限观察确认。

## 离页、刷新与普通重绘

标准 `FORM_OPEN` 与 `FORM_CLOSE` 的通知单位是带回调的问题，多个表单可以同时活动。`FORM_OPEN` 可先于该问题的取值与显示，规范未赋予它拦截整页首次呈现的返回语义。HII Database 的 `RegisterPackageNotify` 提供表单包的新增、删除与更新通知。原生浏览器另需提供当前活动 HII handle、离页事件与同一次访问的边界，才能区分重新进入、包更新、普通重绘，并在输入分派前撤销或重查授权。[UEFI 2.11 §35.5.4](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html) [UEFI 2.11 §34.8.7](https://uefi.org/specs/UEFI/2.11/34_HII_Protocols.html)

整个 Setup Forms 包的 `EFI_IFR_REFRESH` 和 `EFI_IFR_REFRESH_ID` 计数均为零，分别对应由时间间隔和事件组指定的刷新声明。更新包内容是独立的 HII Database 操作，浏览器还可重绘同一页。[UEFI 2.11 §33.3.8.3.60–61](https://uefi.org/specs/UEFI/2.11/33_Human_Interface_Infrastructure.html)

基线的 OVMF 用例会向实际 HII Database 注册原厂包并调用 `UpdatePackageList`，由 OVMF 通知目标 handle 的表单包变化。测试程序的 `changed()` 据此更新代数并撤权，`observe()` 从测试数据复制当前页，`open_page()` 选择页号，`configure()` 写入测试管理标志，`read_key()` 消费预置输入。[基线 HII 测试源码](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/d1918d4b5340c6c2a92ad78ef45be4500ef7d583/W890E-SAGE-SE/0603-menu/tests/ovmf/hii_fixture.c) [基线菜单测试源码](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/d1918d4b5340c6c2a92ad78ef45be4500ef7d583/W890E-SAGE-SE/0603-menu/tests/ovmf/carrier.c)

## 板级输入与原生验收

本板随附的固件包中有 CAP、说明和校验文件。另行核查的本地研发树包含实验适配器、测试及两个恢复的结构头文件，证据归档提供了原厂二进制等分析输入。检查这些资料后，仍缺少可关联到这版 Setup/AMITSE 的厂商浏览器扩展实现或 ABI，以及当前会话授权与页面切换时序的约定。本地资料仅用于追查接口来源，公开静态读回可独立复现。

继续原生路径需要可启动这版 Setup/AMITSE 的板级环境及对应版本的厂商源码或扩展接口。接口应能给出原厂会话的权限、目标表单、包 handle 和离页事件，并明确何时可以拒绝呈现及输入。一次错密应能关联到原生导航请求、输入结束、浏览器拒绝、受保护表单的首次绘制和输入分派计数均为零。一次正确输入应能关联到同一条请求、放行、随后才出现的首次绘制及输入。使用只记录事件类型、角色和顺序的日志即可，无需记录口令或按键内容。

## F10 保存与 Esc 放弃的原生回归项

Ai Tweaker 下的 `ASUS MultiCore Enhancement` 是直接属于表单的 ONE_OF，问题 ID 为 `0x2c28`，问题标志为 `0x14`。原厂英文选项包含 `Auto - Lets BIOS Optimize`（0）和 `Disabled - Enforce All limits`（1）。静态报告记录全部四个选项。

可在独立克隆的原生虚拟机变量盘记录菜单当前值，选择与原值不同的 0 或 1，用 F10 确认保存，完整关机后用同一变量盘启动并在菜单读回。随后在原生菜单再选另一值，使用 Esc 并按屏幕提示放弃修改，完整关机后再次读回已保存值。结束时恢复初始快照或原始选项。当前读回只覆盖控件、标志和枚举值，F10、冷启与 Esc 的行为需要原厂浏览器实际执行。
