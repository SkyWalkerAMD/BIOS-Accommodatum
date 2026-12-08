# W890-SAGE 0603 原厂回调与组合回放

原厂 Security 的两个可见密码问题由本板 AMITSE 的密码控件管理。Ai Tweaker 有普通表单引用和页签两条原生分派路径。独立密码的组合测试在模拟调度者中先调用发布版的门控，再让允许的事件进入原厂代码。

| 路径 | 0603 原厂证据 |
|---|---|
| Administrator / User | Security `0x271D` 中的 PASSWORD 问题分别为 `0x17`、`0x18`，HII flags 均为 0。两者映射到 AMITSE 类型 13。原厂控件工厂均注册回调 RVA `0x230C4`。原厂变量为 `AMITSESetup`。 |
| 同名隐藏动作 | `0x271E`、`0x271F` 是带 HII callback 标志的 ACTION，均处于常量为真的 SUPPRESS_IF 中。 |
| Ai Tweaker 表单引用 | 根表单 `0x2710` 的 Q3 是 flags 为 0 的 REF，指向 `0x2713`。原生目录给出目标页索引 6，类型 1 的回调 RVA 为 `0x22D2C`。 |
| 左右页签 | 类型 14 的输入方法使用所选页的原生索引。菜单回调 RVA `0x22E64` 与 REF 回调写入同一浏览器当前页字段。 |
| 受保护页面 | AMITSESetupData 含 383 个页面。索引 6–32 的 27 页与独立解析 IFR 引用得到的集合一致。对全部 383 页的静态控件逐一检查，子树外指入子树的显式引用只有根表单 Q3。 |
| F10 | 原厂 9 项热键表中 scan `0x14`、无修饰键，从回调 RVA `0x4B4D8` 经 `0x202D0` 进入保存处理程序 `0x20300`。 |

上述 RVA 全部相对于 SHA-256 为 `ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7` 的本板原厂 AMITSE PE。原厂 AMITSESetupData 数据体 SHA-256 为 `b16cf45d90a4faa6d63cb9c4442654cc1e62c4681c669a2ccce0d8990da9d2bb`。校验器在本板原厂 CAP 内解开两层压缩，核对 FFS GUID、UI 名、组件摘要、页面与 IFR 记录和实际分派指令。[静态校验报告](evidence.json)

## 离线复现

在同时含有 `build.py`、`board_profile.py`、`verify_baseline.py` 和 `native` 的板线目录打开 PowerShell。输入可使用原厂 ZIP 或其中的 CAP。静态校验仅依赖 Python 3.11 以上的标准库。x64 回放使用 Unicorn 2.1.4。组合测试在 Windows x64 上使用 Zig 0.14.1 和同一 Python 解释器。将示例路径替换为已准备好的离线输入、工具和项目临时目录。若 Unicorn 已在该解释器的模块路径中，可省略 `--deps`。

```powershell
$stock = 'F:/inputs/Pro-WS-W890-SAGE-ASUS-0603.CAP'
$releaseEfi = 'F:/inputs/W890-SAGE-0603-AiTweaker-VM.efi'
$zig = 'F:/tools/zig-x86_64-windows-0.14.1/zig.exe'
$deps = 'F:/tools/offline-python-modules'
$work = 'F:/project/BIOS-Accommodatum/.tmp-codex/W890-SAGE/nativescan/composition'
python -B native/verify_native.py $stock
python -B native/replay_native.py $stock --deps $deps
python -B native/compose_navigation.py $stock --deps $deps --zig $zig --efi $releaseEfi --work $work
```

原厂回放的 14 项执行了 AMITSE 实际的控件表搜索和回调注册、REF 选页、页签进入与返回、无关事件处理和 F10 分派。控件分配、对象和事件载荷由测试提供。原厂密码认证对话框、口令值及其持久化不在这 14 项的执行范围内。[原厂 x64 回放结果](replay.json)

组合测试重新构建交付 EFI，并用 `--efi` 核对整个文件的摘要。随后将该次构建实际链接的 `gate.obj`、`password_core.obj`、`password_crypto.obj` 和 `w890_store.obj` 链成测试 DLL。17 项测试覆盖初始登记权限、空状态、错误口令与节流、REF 与页签的授权进入、退出重入、直接请求受保护子页、有无受保护修改的 F10 分派。每次生成随机口令，报告只保存状态码和页号。[门控组合回放结果](composition.json)

模拟调度者和 UEFI 变量服务是测试夹具。允许时会执行原厂浏览器代码，REF 在实际赋值目标页后停止，页签执行到原厂回调返回，F10 执行到原厂保存处理入口。直接子页的请求由测试构造。原厂表单阶段 3 的循环在逐题分派返回后检查浏览器状态，未将返回码直接用于拒绝进页。当前证据尚未建立能同时覆盖页签、收藏、历史、直接 SendForm 和 F10 的原厂扩展接口。完整原厂 GUI、F10 完整回写以及板上冷启动仍需分别验证。
