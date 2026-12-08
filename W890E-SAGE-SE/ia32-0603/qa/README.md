# IA32 冷启动独立复核

ASUS Pro WS W890E-SAGE SE 原厂 0603 的平台 PE32 PEIM 在 IA32 OVMF 正常调度下执行，随后交给 DXE 的列表中出现一个目标 HOB。独立核验从每次新建的 QEMU 进程和空白 VARS 开始，分别读取 TCG 实际执行的代码块和暂停来宾的物理内存。复核范围是这一份 SE PEIM 在 Q35 上的行为；本板实机和原厂完整启动链仍待验证。

| 独立冷启动 | PEI 执行 | 到 END 为止的记录数 | 目标 HOB |
| --- | --- | ---: | --- |
| 实验组第一次，确定加载地址 | 原厂入口加载记录、READY PPI、下一个 PEIM | 83 | 1 个 |
| 对照组，原始 IA32 OVMF CODE | 无该模块的加载记录，受监测地址的执行次数为零 | 76 | 0 个 |
| 实验组第二次，开启 TCG 跟踪 | 原厂入口、目标查找未命中、`CreateHob` 成功返回、目标数据初始化 | 83 | 1 个 |

两次实验的目标均为第 75 条记录。PI `HobLength` 为 936 字节，其中 24 字节为 GUID 扩展头。余下 912 字节的 SHA-256 为 `8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3`。包含头部的整条记录 SHA-256 为 `a35ac73a7d01fadd4f3982b72f9e67809287c9240b8f49ef6f75bca062673221`。独立结果与主实验的两对冷启动逐项相符。[独立结果](independent.json)

## 证据与边界

- 从摘要固定的 SE CAP 单独核对完整 FFS、节类型、IA32 机器类型和映像摘要。同一 GUID `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f` 下有平台 PE32（3,394 字节 FFS）和 FSP-M TE（2,754 字节 FFS）。实验 CODE 解压后的 PEI 固件卷仅多出那份完整平台 PE32，原有 FFS 的字节和顺序一致。TE 仅作静态身份核对。
- 校准启动由 PEI Core 打印的 GUID、加载地址与入口确定待跟踪位置。全新实验来宾中，QEMU TCG 按顺序执行原厂模块 RVA `0x359`、`0x733`、`0x748`、`0x8ac`、`0x8b8`、`0x75c`。其中 `0x8ac` 是 PEI `CreateHob` 间接调用返回后的指令，`0x8b8` 是成功分支。目标创建例程入口前共用服务还有五次成功返回，其次数单独记录。依赖 PPI 在该模块加载前已安装，READY PPI 的安装出现在模块的加载区间内。
- 来宾测量器从每条 PI 记录读取 `HobLength`，按实际头后跨度计算 SHA-256。源码没有目标的预设长度、载荷字节或预期摘要。宿主只采用该 EFI 配置表的地址及所处内存区上界，从 PHIT 按 PI 头逐条前进，自行找到 END，再与来宾给出的计数、长度和摘要比较。[来宾测量器](../reader.c) [独立解析器](inspect_readback.py)
- 对照组直接只读挂载原始 `edk2-i386-code.fd`。跟踪对照和实验使用相同 Q35、TCG、CPU、设备、内存配置和本次新编译的 EFI 应用。公开结果仅含计数、固件相对地址、输入身份和观察摘要。

## 重放

在本目录执行。`$stock` 为 SE 原厂 0603 CAP 或含该 CAP 的 ZIP，`$qemu` 为 QEMU 系统模拟器，`$zig` 为 Zig 0.14.1，`$share` 包含匹配的 IA32 OVMF CODE 和 blank VARS。`$work` 与 `$out` 选择项目 `.tmp-codex` 下的临时目录和结果文件路径。`$main` 为主实验的 `ia32-results.json`。

```powershell
python -B .\check_run.py $stock --qemu $qemu --zig $zig --ovmf-dir $share --work $work --compare $main --report $out
```

每次重放都从源码编译测量器，重建实验 CODE，并为三个冷启动分别复制空白 VARS。省略 `--compare` 可只运行独立核验。原始 HOB、TCG 全日志和临时镜像均在重放工作目录内处理，正常退出时自动清理。
