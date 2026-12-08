# W890-SAGE 0603 离线验收

从包含本目录的 W890-SAGE 源码目录运行。使用 Python 3.11 或更高版本、Zig 0.14.1、QEMU x86_64 及配套 OVMF CODE 和空白 VARS。Windows 的 QEMU 可执行文件旁应有完整的 `share` 目录。所有虚拟机均使用 TCG 和本地只读启动介质，参数中的工作目录指向项目的 F 盘临时目录。

## 固件基线和异板负例

将 `$stockZip`、`$stockCap` 指向非 E 型号的 0603 原厂文件，`$seCap` 指向 W890E-SAGE SE 的原厂 0603 CAP。`$qa` 为已有的项目临时目录。

```powershell
python -B qa/check_boards.py --stock-zip $stockZip --stock-cap $stockCap --se-cap $seCap --report "$qa/boards-result.json"
```

脚本先独立核对三个完整文件的摘要，再以子进程调用基线校验器。两个 CAP 均为 67,112,960 字节。负例要求输入确实是 SE 的已知固件，并在板型摘要检查时返回退出码 1。

## 虚拟机

先按本板构建说明取得 VM 应用。将 `$zig`、`$qemu`、`$code`、`$varsTemplate`、`$app` 分别指向编译器、虚拟机程序、`edk2-x86_64-code.fd`、`edk2-i386-vars.fd` 和待测的 `W890-SAGE-0603-AiTweaker-VM.efi`。

```powershell
python -B qa/build_probe.py --zig $zig --firmware $stockZip --work "$qa/probe-build"
python -B qa/run_vm.py --qemu $qemu --code $code --vars-template $varsTemplate --application $app --probe "$qa/probe-build/W890-SAGE-0603-QA-WriteFailure.efi" --work $qa --report "$qa/vm-result.json"
```

每次运行新建一份空白 VARS 副本和四组随机测试口令。脚本用 QMP 键盘事件操作发布应用，通过 UEFI 输入协议提交 Enter、Esc 和 F10。七个独立 QEMU 进程共用这份 VARS，运行结束后由 Python 从 pflash 解析活动变量、验证属性、记录代次、校验和与独立 PBKDF2 计算结果。报告仅包含公开标记、测试点和文件摘要。

| 冷启动 | 验收对象 |
|---|---|
| 1 | 空状态、两个受保护入口、Advanced 与 Security、重复输入确认、首次设密、退出丢弃和重入撤权 |
| 2 | 同源故障探针对 F10、改密、清除的三次写入注入非法属性，实际调用 OVMF `SetVariable` 并验证其返回 `EFI_INVALID_PARAMETER`。F10 保留待保存值，Esc 恢复原值，宿主比较完整的活动记录 |
| 3 | 失败写入后的旧密码与被拒替换密码、重入限速、真实 F10 扫描码和持久化字段、错误旧密码与授权改密 |
| 4 | 改密后的旧密码拒绝、新密码通过、收藏夹子页、子树内授权、放弃临时修改和错误旧密码清除 |
| 5 | 另一驻留实例经过当前口令授权，改写同一份真实凭据。已授权的第一个实例收到下一次实际按键时离开受保护页，丢弃待保存的值；在该故障实例内再次进入也被拒绝 |
| 6 | 发布 EFI 在冷启动后拒绝第二个实例改密前的旧密码，接受新密码；授权清除使活动记录的盐和验证值清零 |
| 7 | 清除状态跨冷启动、收藏夹入口、Advanced 和无修改 F10 |

第 1、3、4、6、7 次均回读并核对启动介质上的同一份发布 EFI。第 2、5 次使用的探针由 `fault_probe.c` 与本板完整前端、密码核心、存储适配器和虚拟机服务编译而成。故障探针先核验两个测试变量的名称、GUID 和原始参数，再在调用 OVMF 的写入边界传入无效属性。仅在已授权的 VM 测试会话内，探针还可接收 F9，要求第二个驻留实例通过当前口令验证后执行一次正常改密，用于检验原实例的授权失效。原厂 ASUS Setup、Administrator 和 User 密码的实机交互不在这些虚拟机用例的覆盖范围内。
