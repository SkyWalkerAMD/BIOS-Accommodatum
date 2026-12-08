# W890-SAGE 0603 原厂协议发布链

本板两项 Setup 启动依赖的发布者均已在组件回放中返回 `EFI_SUCCESS`。原厂数据驱动发布 `83e72b1e…`，原厂功能驱动获取它，再发布 `fd480a76…`。实验使用原厂 PCD 代码和本板 token 数据，UEFI 服务、内存和计时器由 Unicorn 建模。真正 PI 虚拟机的启动状态单独记录。[组件回放结果](chain-replay.json) · [PI 虚拟机记录](../README.md)

## 两个 DXE 发布者

| 本板原厂 FFS | 输入与实测输出 |
|---|---|
| `FE9AF6AA-17F9-4A67-B009-E37579385DE5` | DEPEX 需要 `13a3f0f6…`。入口检查 GUID HOB `7650a0f2-0d91-4b0c-923b-bdcf22d16435`。缺少 HOB 时 RVA `0x128d` 返回 `EFI_NOT_FOUND`，两个事件均关闭。存在时申请低于 4 GiB 的运行时页面，复制 `0x390` 字节，在 RVA `0x1264` 调用 `InstallProtocolInterface` 发布数据接口 `83e72b1e-6842-407c-96c3-6bdee8255034`。 |
| `56D60EE4-5CCF-485C-BBBB-FEDAE2B24146` | DEPEX 需要 `13a3f0f6…` 和 `83e72b1e…`。RVA `0x12da` 读取后者。原厂初始化完成后，在 RVA `0x115e` 调用 `InstallMultipleProtocolInterfaces`，以自己的函数表 RVA `0x5138` 发布 `fd480a76-b134-4ef7-adfe-b0e054639807`。 |

`56D60EE4` 在初始化中查找 `76c8dfce-9908-4fc2-982f-6c0302dc2f6c`。若环境尚未发布该接口，原厂代码按固定长度依次复制下表前三项 HOB，组合成一个运行时接口并发布。用于校准的 `3fca54f6…` HOB 缺失时，还会在端口 `0x508` 读 24 位 PM Timer。回放为该端口提供递增计数，核对三份复制来源与组合后的全部有效字节。[运行记录](chain-replay.json)

## 板级 HOB 的初值与后续更新

普通 IA32 PEIM `C7D9BAF4-DC9D-4B22-B4E7-7500EAA7B67F` 完整入口在回放中创建六个 GUID HOB。这次仅传递其中四份可逐字节核对的有效负载。两次使用不同 HOB 分配地址，整段内存分别预填 `00` 和 `A5`。[两组记录及 SHA-256](replay.json)

| GUID | 原厂有效长度 | 两次回放的初始有效负载 | PI 对齐填料 |
|---|---:|---|---:|
| `3c1526ff-d33e-4ba8-970d-4b9f289250a5` | `0x121` | 全零 | 7 字节 |
| `7080648f-430e-430c-bc7a-6625d4583b74` | `0xa68` | 全零 | 0 字节 |
| `ac45d3d6-a36e-43a6-ad17-0a45bb47bed6` | `0x15c` | 全零 | 4 字节 |
| `7650a0f2-0d91-4b0c-923b-bdcf22d16435` | `0x390` | 仅 `+0x2c5=F5`、`+0x2c6=07` | 0 字节 |

原厂 RVA `0x65c → 0x7cd → 0x300` 清零前三项的有效长度。7 字节和 4 字节对齐填料完整保留了原分配区的预填值。功能驱动按有效长度读取，组件回放另外生成自己的对齐填料。其余两个 HOB `3161ac56…` 和 `a6a8d25b…` 含指针。模型只使用上述四项板级输入。

`0x390` 项的初始 SHA-256 是 `8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3`。C7D9 同时安装 `6052067b…` PPI，接口指向该项数据。后续原厂 PEIM `2c6cacc6-6c3c-4aa7-b2de-384dae2b0352` 依赖 PCD 和 C7D9 发布的 `4dde9cda…`，在 RVA `0x417/0x41d` 把自身映像表地址写入 `+0x384/+0x388`。另有 C7D9 的 `87cce352…` PPI 通知会把接口 `+4` 起的 `0x121` 字节写回 `3c1526ff…`。完整开机后的 HOB 会受后续模块和本次地址空间影响。[发布者与写入位置](ownership.json)

## 原厂 PEI 依赖和 PCD 宽度

- 普通 PE32 路线的 `9b3ada4f…` PcdPeim 为 TRUE DEPEX，初次注册 shadow 后在 RVA `0x165f` 调用 PEI `InstallPpi` 安装 `01f34d25-4de2-23ad-3ff3-36353ff323f1`。其再次进入的分支在 `0x1684` 使用 `ReInstallPpi`。普通 C7D9 的 DEPEX 仅需该 PPI。
- TE 路线中，SEC core `c2f9ae46…` 的 PPI 参数列表包含 `a1eeab87…`。同卷的 PcdPeim TE 与 DebugServicePei `b73f81b9…` TE 均依赖这一标记。后者在 RVA `0x41c` 调用 `InstallPpi`，发布 `999e699c-b013-475e-b17b-f3a8ae5c4875`。TE 版 C7D9 同时依赖 `01f34d25…` 与 `999e699c…`。普通 PE32 版 DebugServicePei 自身只依赖 PCD，在 RVA `0x508` 发布其接口。两条路线的 FFS、PE/TE 哈希和依赖表达式均由原厂 CAP 核对。[静态复核](ownership.json)
- 普通 PcdPeim 从自己的 RAW 读取默认 SKU，申请 `EA296D92…` GUID HOB，清零初始化区和未初始化区之和，再仅复制 RAW 定义的初始化长度。组件回放实际执行该入口，获得 28,997 字节的 PCD 数据库，SHA-256 为 `8df5074c2d708af4e31a166f675fd40bfbaf38aec804261b1a9f110e664fdda8`。383 个 PEI 本地 token 中，`0x20/0x21` 的描述符为 `0x08006f98/0x08006fa0`，都对应未初始化区中初值为零的 UINT64。[原厂数据库构建](pcd.py)
- 原厂 PcdDxe `80cf7257…` 通过 FV2 `ReadSection` 取得本 FFS 的 RAW，并在 RVA `0x10e1` 一次发布 `11b34006…` 和 `13a3f0f6…`。原厂前一接口表的 `+0x20/+0x90` 对应 `Get64/Set64`，方法 RVA `0x12b4/0x1454` 均明确传入 8 字节长度。56D6 在 `0x1d40` 执行 `Get64(0x20)`，空值时申请一页，在 `0x1d83` 执行 `Set64(0x20, 页地址)`。若可选接口 `f4ccbfb7…` 存在且相关方法返回启用状态，另一个分支在 `0x1e5b/0x1e97` 读写 `0x21`。本次模型没有该可选接口，原厂代码继续注册 FD48，另一 token 仍为零。[逐项执行记录](chain-replay.json)

## 复现

在本板目录使用 Python 3.11+。静态复核只依赖标准库。回放使用 Unicorn 2.1.4。下面的路径参数可指向本板原厂 ZIP 或 CAP。将命令最后的依赖路径换为已离线安装 Unicorn 的目录，已在解释器环境安装时可省去 `--deps`。三个命令均在标准输出生成 JSON。

```powershell
$project = (git rev-parse --show-toplevel)
$scratch = [IO.Directory]::CreateDirectory((Join-Path $project '.tmp-codex/W890-SAGE-native02/providers/tmp')).FullName
$env:TEMP = $env:TMP = $env:TMPDIR = $scratch
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PIP_CACHE_DIR = Join-Path $project '.tmp-codex/W890-SAGE-native02/providers/pip-cache'
$env:UV_CACHE_DIR = Join-Path $project '.tmp-codex/W890-SAGE-native02/providers/uv-cache'
$firmware = 'baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP'
python -B native-startup/providers/inspect_providers.py $firmware
python -B native-startup/providers/replay.py $firmware --deps F:/offline/python
python -B native-startup/providers/replay_chain.py $firmware --deps F:/offline/python
```

最后一项将三个 DXE 装入同一客体地址空间，按原厂重定位表执行加载，保留零页未映射。它按各自真实入口运行 PcdDxe、数据发布者、功能发布者。随后原厂 AMITSE 的有界检查在第一个模型缺少的标准 HII 服务请求处停止。覆盖范围截至该请求，完整浏览器、密码与 F10 由各自的单独验证记录说明。[原生菜单与组合测试](../../native/README.md)
