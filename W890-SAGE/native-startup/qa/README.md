# W890-SAGE 0603 独立复验

`vm01-rerun.json` 记录了在全新 OVMF VARS 上复验已发布 VM01 的结果。输入固定为 Git 提交 `22d8cb853620367259d5acf8d5f91cfc5b15415b` 的两个 EFI 和测试脚本。7 个无网 QEMU 进程连续使用一份 VARS，37 组通过。原厂 W890-SAGE ZIP 和 CAP 均通过板型检查；同尺寸 W890E-SAGE SE 原厂 0603 CAP 返回退出码 1。

原测试在每个进程退出时从 pflash 校验变量，复算已启用凭据的 PBKDF2。这里另用独立读取器在最终 pflash 中查找两个精确变量名，检查所属 EDK II 变量卷、GUID、活动状态、长度和属性。口令记录保留授权清除后的第 4 代，盐和验证值为零；F10 保存的单字节字段为 1。公开报告只保留状态和摘要。[本次结果](vm01-rerun.json)

## 离线复现

将 `$vm01` 指向上述提交的 `W890-SAGE` 目录，`$qa` 指向一个 F 盘项目临时目录。准备 Python 3.11+、QEMU x86_64、OVMF CODE、空白 VARS 模板和两个板型的原厂固件。示例中的 `$capsule` 指本板 CAP，`$seCapsule` 指同版本 SE 的 CAP。QEMU、OVMF 和输入固件的实测版本或摘要见报告。可重建的两个 EFI 已随 VM01 交付。

```powershell
New-Item -ItemType Directory -Path $qa -Force | Out-Null
python -B "$vm01/qa/check_boards.py" --stock-zip $stockZip --stock-cap $capsule --se-cap $seCapsule --report "$qa/boards.json"
python -B "$vm01/qa/run_vm.py" --qemu $qemu --code $code --vars-template $blankVars --application "$vm01/artifacts/W890-SAGE-0603-AiTweaker-VM.efi" --probe "$vm01/artifacts/W890-SAGE-0603-QA-WriteFailure.efi" --work "$qa/runs" --report "$qa/boots.json"
python -B ./summarize_vm01.py --vm01 $vm01 --board-report "$qa/boards.json" --vm-report "$qa/boots.json" --runs "$qa/runs" --output "$qa/independent.json"
```

每次运行生成新的合成口令和随机盐，因此 pflash 摘要随重跑变化。汇总脚本按本次第七个进程的摘要选择 VARS，并核对七段之间的连续性。上述七次运行覆盖 VM01 测试前端的行为；原厂浏览器启动由板线的单独测试记录。

## 原厂 PEIM 与 HOB 读取器

另用全新 IA32 OVMF 做两次冷启动。原始 OVMF 中没有目标 HOB；加入经摘要核对的本板原厂 PEIM 后，读取器找到一份 912 字节的公共初始数据，SHA-256 为 `8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3`。另外三个已知 GUID 的有效长度分别为 289、2664、348 字节，实测均各有一个实例且有效字节全零。读取器只输出这三项的观察标记，跳过 PI 对齐填料。空白对照也核对了三个标记均未出现。[两次 IA32 冷启动结果](reader-rerun.json)

在这份 OVMF 中，DXE 发布的 HOB 列表地址高于 PHIT 中保留的 PEI 结束地址。读取器用 `GetMemoryMap` 查得当前列表所在的客体内存描述符，以其边界防止越读，并要求遇见长度 8 的逻辑 END HOB 后才出具结果。

```powershell
python -B ./check_reader.py --zig $zig --qemu $qemu --code-ia32 $codeIa32 --vars-template $blankVars --firmware $stockZip --work "$qa/reader" --report "$qa/reader.json"
```

## 原厂 Q35 浏览器与 DXE 分派

独立重复 Q35 的两种计时器映射。默认映射下四次采样均在原厂 AMITSE 的计时等待中。对齐后四次采样均进入 OVMF 的 `PcdDxe`，记录 `Service.c(413)` 的 PCD 数据长度断言。两次启动中，F2 和方向键前后的帧摘要均相同；提前注册的 FormBrowser2 属于 OVMF 自身的 `SetupBrowser.efi`。原厂 Ai Tweaker、Administrator 和 User 的界面操作未进入这两次验收。

在独立运行的整合链中，验证了 4,213 字节交接数据与四个 IA32 观测段逐段一致。五份 DXE 原始日志均从固件卷提交标记后重新解析。空白对照的原厂 Data 驱动返回 `Not Found`；传入数据后，单独的 Data 驱动发布协议并正常返回，Setup 依赖记录为 `110111111`。另外三种组合都停在 `PcdDxe` 的数据长度断言，QMP 采得的工厂调用来源分别是第二个原厂提供程序、同一提供程序和 AMITSE。这五次均未观察到本板 Setup 表单注册。[独立复读结果](startup-rerun.json)

```powershell
python -B ../run.py browser --qemu-dir $qemuDir --zig $zig --firmware $stockZip --work "$qa/browser"
python -B ../run.py chain --qemu-dir $qemuDir --zig $zig --firmware $stockZip --work "$qa/chain" --keep-logs
python -B ./review_startup.py --chain-work "$qa/chain" --browser-report "$qa/browser/browser-result.json" --reader-report "$qa/reader.json" --output "$qa/startup-review.json"
```
