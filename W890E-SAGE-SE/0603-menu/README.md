# ASUS Pro WS W890E-SAGE SE 0603 · Ai Tweaker 独立密码

本版提供可链接的 x64 菜单组件和 QEMU TCG 专用 EFI。Security 页的管理动作和 Ai Tweaker 的进入检查使用同一个 Runtime02 密码服务。板型与版本由完整原厂 CAP 的 SHA-256 校验。原生 ASUS Setup 的菜单绑定和实机验收仍待完成，本版没有生成修改版 CAP。

## 菜单行为

| 操作 | 行为 |
|---|---|
| 首次设置 | 独立变量缺失时，Ai Tweaker 保持锁定。在具备原平台 Security 管理权限的会话选择 **Ai Tweaker Password**，输入两次新密码。支持 8 至 128 个可打印 ASCII 字符，输入时显示星号。 |
| 更改 | 在同一动作中依次输入当前密码、新密码和确认密码。错误的当前密码或两次新密码不一致时保留原凭据。 |
| 进入 Ai Tweaker | 每次新进入都验证当前密码。同一次访问内的重绘无需重复输入。离页、按 Esc 退出或 HII 包刷新会撤销本次授权。 |
| 清除 | 选择 **Clear Ai Tweaker Password**，输入当前密码并按 Y 确认。成功后持久化一条明确的停用记录。冷启动后可以直接进入 Ai Tweaker。 |
| 取消和写入失败 | 提交前取消不会写变量。固件拒写且读回旧值一致时可以重试。假成功、读回不确定或撕裂会关闭本次启动的受保护访问。下次启动重新读取完整记录。 |

独立变量为 `AiTweakerPasswordW890V1`，GUID 为 `7aa1505b-ef11-4c41-9002-427f826903e6`。记录长 128 字节，使用 32 字节盐和 600,000 轮 PBKDF2-HMAC-SHA256，变量属性是 `NON_VOLATILE | BOOTSERVICE_ACCESS`。普通菜单和原有管理员、用户密码动作都转交平台原回调。新增提示及帮助在九种显示语言中均使用英文。

## 提供的文件

- [W890MenuFlow0603.lib](artifacts/W890MenuFlow0603.lib) 供可信浏览器所有者在源码层链接。组件对接 Management04 ACTION 分派、UI08/Navigation08 的导航判定、Runtime02 对话框和变量事务。
- [W890MenuFlow.QEMU_ONLY.efi](artifacts/W890MenuFlow.QEMU_ONLY.efi) 是回归测试实际启动的 EFI。测试使用原厂 HII 表单、公开测试输入和私有 OVMF 变量盘。
- [源码](lock_w890_sage/)、[宿主回归](tests/host/)、[OVMF 回归](tests/ovmf/) 和 [SHA-256 清单](SHA256SUMS.txt) 可用于独立复核。

## 验证范围

本版通过 393 项宿主菜单检查（20 个全新进程）、13 组 HII 发布事务用例，以及 5 次 OVMF 冷启动中的 182 项客体检查。OVMF 将写前中断与写后、读回前中断安排在不同的进程中。

| 层级 | 证据 |
|---|---|
| 原厂 CAP | 从 67,112,960 字节的 CAP 中解压并分别核对 Setup、AMITSE 的 PE32 和实际 HII 包。Security 为 `0x271D`，Ai Tweaker 为 `0x2713`。[原厂回读](validation/stock.json) |
| HII 内容 | 在原厂 Security 表单增加 `0xFFD0`、`0xFFD1`、`0xFFD2` 三条 ACTION。移除新增的 45 字节后，所有原有 IFR 操作码均与原厂一致。四个原生管理员及用户密码控件均保留。构造时逐字节保留 `x-UEFI-AMI` 关键字包。[逐字节比对](validation/hii.json) |
| 密码核心与构建 | 复跑原始密码核心的 1,844 条断言及 5 个原生 x64 对象编译。将发布库全部成员链接，核对 Windows 运行库导入表为空。[离线检查](validation/offline.json) · [库构建](validation/component.json) |
| 宿主菜单流程 | Windows 中运行编译后的菜单、密码处理函数、掩码对话框及变量事务。每次模拟冷启动创建独立进程。平台密码使用测试处理器，核对原六参数、输出和返回状态。持久化数据另用 Python PBKDF2 校验。[宿主结果](validation/host.json) |
| Management04 发布事务 | 通过源码级故障夹具检查 HII 更新、回读、外部变动和回滚。在 OVMF 中，真实的 `mp_bind` 和 `mp_identity` 校验来自 CAP 的 Setup、AMITSE 头部及代码字节。真实 `mp_publish` 和 `mp_rollback` 在真实 HII 数据库提交并恢复完整原包。测试提供 LoadedImage 元数据和发布权限窗口，原厂模块只作为只读输入。[事务检查](validation/native.json) · [客体结果](validation/ovmf-results.json) |
| OVMF | 多次独立 QEMU 进程复用一份私有 VARS。客体实际注册、更新、导出 HII 包，经真实协议找到 ConfigAccess，使用 Runtime Services 读写变量。测试程序提供页面选择、键盘事件和平台密码回调。EDK II 导出关键字包时会增加与六个新增字符串 ID 对应的空位。逐次检查和变量盘摘要见[冷启动结果](validation/ovmf-results.json)。 |

原厂 CAP 的 SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。实际 ASUS 浏览器仍需提供可信的选中页面、原平台管理权限、会话生命周期及表单变更通知，在保护页显示和输入前调用菜单检查。ASUS 平台管理员密码的实机操作仍待验收。

## 复现

在本目录使用 64 位 Windows Python 3.10 或以上、Zig 0.14.1 和 QEMU 11.1.0 TCG。将原厂 0603 CAP 或包含该 CAP 的 ZIP、Zig、QEMU 和 OVMF 放在工程所在数据盘。OVMF 输入文件为 `edk2-x86_64-code.fd` 和 `edk2-i386-vars.fd`，运行器会核对两者的 SHA-256。下例从 PowerShell 调用，参数路径可替换成本机实际位置。

```powershell
python -B .\reproduce.py F:\firmware\Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP `
  --zig F:\tools\zig-0.14.1\zig.exe `
  --qemu F:\tools\qemu\qemu-system-x86_64.exe `
  --ovmf-dir F:\tools\qemu\share
```

入口依次执行原厂回读、离线检查、库构建、HII 比对与发布事务、模拟 NVRAM 回归和 OVMF 冷启动。默认在仓库的 `.tmp-codex/w890e-0603/replay/` 保留结果，并核对库构建、HII 测试和 OVMF 链接的组件 SHA-256 一致，以及实际启动 EFI 的 SHA-256。各测试入口支持 `--help`。
