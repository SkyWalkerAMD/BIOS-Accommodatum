# ASUS Pro WS W790E-SAGE SE 1904 NATIVE12 · 原生菜单绑定

本轮在原厂 1904 和 NATIVE12 完整审查镜像中读回了同一份 Setup HII 资源，又用独立测试句柄在 OVMF 的 HII Database 和 HII String 服务中运行了 51 项检查。两次从干净 VARS 启动、独立编译的复跑得到相同的测试 EFI、客体标记和结果 JSON。

| 从 1904 镜像读回的项目 | 结果 |
| --- | --- |
| Security | 表单 `0x271E`。原生 Administrator Password 与 User Password 是 `PASSWORD` 问题，ID 分别为 `0x0018`、`0x0019`。 |
| Ai Tweaker | 根表单 `0x2714`。按本 formset 的静态本地 `REF` 遍历，包含根在内有 26 个表单、1,986 条问题操作码，其中原生 `PASSWORD` 操作码为 0 条。 |
| 防护表 | 三份已核验的 Setup、AMITSE 和 Provider PE 中各有同一份 28 项表单 ID 数组。它由上述 26 个表单以及 My Favorites `0x2712`、ASUS User Profile `0x272C` 组成。 |
| Setup 的 ConfigAccess | 原厂与候选的 `ExtractConfig` 指向同一相对地址。候选的 `RouteConfig` 和 `Callback` 指向本版防护入口。各字段读自独立镜像中的 PE 表，见结果 JSON。 |
| HII 载荷 | PE 资源树 `HII/1/1033` 中，1,390,161 字节的 Setup 包列表在原厂与候选镜像间逐字节相同，含一个表单包、十个字符串包。NATIVE12 在运行时添加独立密码动作。 |

测试在独立句柄上注册了完整原生 HII 载荷，只将外围包列表 GUID 改为测试用值。内层 formset、各表单和十个原生字符串包取自审查镜像。夹具通过 UEFI `LoadImage`、`StartImage` 启动从镜像提取的冻结 Provider，验证独立句柄请求进入、设置和清除均被拒绝。经历多次发现定时周期后，该句柄的 HII 数据仍与原始导出一致。

夹具随后使用冻结的 `policy_ifr_insert` 和真实 HII 协议更新自己的包。Security 末尾增加了设定或更改 `ACTION 0xFFE0`、清除 `ACTION 0xFFE1`，两行都以回调处理，变量存储 ID 为零。回读验证了精确增加的 30 个字节、原生表单的全部其余操作码、十种语言下四条管理文本的解析、重复插入拒绝，以及恢复后的整包逐字节一致。管理文本沿用 Provider 中的英文原文。

### 实机待验收

真实 ASUS DXE 的自动发现、原生 Setup 句柄的安装时序、AMI 浏览器对两个新问题的实际回调，以及从顶栏、搜索、收藏、配置档和其他动态入口进入、退出、重进后的画面及保存行为，均待 SE 主板验收。上述 51 项属于菜单结构及独立 HII 服务回归。密码记录跨启动的测试另行记录。

### 复现

在包含 `verify_menu.py` 的目录运行。以下 PowerShell 示例使用 Python 3.11 或以上版本、Zig 0.14.1、Windows x64 QEMU 11.1.0，以及该版本的 OVMF CODE、VARS 模板。将本板原厂 1904 CAP 放到示例中的 `inputs` 路径，或者将 `--stock` 改为本机原厂 CAP 或包含它的 ZIP。

```powershell
$root = (git rev-parse --show-toplevel)
$cache = Join-Path $root '.tmp-codex/W790E-SAGE-SE'
$tools = Join-Path $cache 'tools'
$review = Join-Path $root 'W790E-SAGE-SE/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip'
$stock = Join-Path $cache 'inputs/Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP'
$zig = Join-Path $tools 'zig-x86_64-windows-0.14.1/zig.exe'
$qemu = Join-Path $tools 'qemu/qemu-system-x86_64.exe'
$share = Join-Path $tools 'qemu/share'
$work = Join-Path $cache 'native-menu'
python -B ./verify_menu.py --candidate $review --stock $stock --zig $zig --qemu $qemu `
  --ovmf-code "$share/edk2-x86_64-code.fd" --ovmf-vars "$share/edk2-i386-vars.fd" `
  --work $work --report "$work/result.json" --markers "$work/ovmf-hii.log"
```

仅核对镜像结构可使用 `python -B ./verify_menu.py --static-only --candidate $review --stock $stock`。省略 `--stock` 时，报告会标明这次只读取了 NATIVE12 审查镜像。完整运行将编译和虚拟机临时文件置于 `--work`，成功时清理一次性目录，失败时保留该次诊断资料。完整运行的报告和客体日志分别见 [result.json](result.json) 和 [ovmf-hii.log](ovmf-hii.log)。

| SHA-256 对象 | 摘要 |
| --- | --- |
| 原厂 1904 CAP | `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3` |
| NATIVE12 完整审查镜像 | `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02` |
| 完整 Setup HII 包列表 | `1f0a31e8582dbeabd4a2cc39500d2843e4b7cee0ed5b8b086bdbf5bd348f0cae` |
| 本轮菜单测试 EFI | `12988e1b0040986cc044cbbfc1e0cedb1a989085abca59207d3b2b522ecf019f` |
| 本轮客体标记日志 | `2aeadd6e16fb0a49c748160777b1e2bb4b15373ab2bd860b99d6edfe30524fa2` |
| 本轮结果 JSON | `cd867ba3c789108d9e5d74664a80502815861ef5ab28f96bab33c99258e71f6b` |

`efi.h` 取自冻结 Provider 的 UEFI ABI 定义。`policy_ifr.inc` 是冻结 `provider/source/policy.c` 从 `static uint32_t get32` 起到文件末尾的原始片段。完整冻结 `policy.c` 的 SHA-256 为 `b3c72cf7d774cd4a5f469fef08b2227ec09d1063a6a08d0fedee94618e1f35f7`，片段的原始归档摘要为 `36e70abacfb0f717ef9ae9dea2be4059eaffa3b99aad4b4f521de5311b58931b`。运行器按 LF 核验源码，兼容 Windows 与其他文本检出方式。审查镜像识别、HII 导出、各语言回读和客体标记在运行时重新计算。
