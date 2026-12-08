# 0603 板级 HOB 的独立交叉核对

从 ASUS Pro WS W890E-SAGE SE 原厂 0603 CAP 展开 2,343 份 `body.bin`。其中六个可执行节各含一个 `7650a0f2-0d91-4b0c-923b-bdcf22d16435` 的小端 GUID 字面量。按每个节所属的 FFS 文件头分类，四个是 PEIM，一个是 DXE 驱动 `fe9af6aa…`，一个是 SMM 模块 `02ba5cfc…`。这一计数仅覆盖展开内容中完整出现的字面量。各映像、原厂 CAP 和提取器的 SHA-256 见 [review.json](review.json)。

| PEIM | 独立核对结果 |
| --- | --- |
| `c7d9baf4…`，平台 PE32 和 FSP-M TE | 本机 Ghidra 在平台 PE32 中追到受 PPI 状态约束的入口、目标 HOB 查找及未命中后的 `CreateHob`。两个映像中该例程各长 118 字节，108 字节相同，10 个差异字节全部位于 GUID 地址和四个直接调用的地址操作数中。 |
| `817b8ce3…`，FSP-M TE | 独立读取 TE 地址映射，用 Capstone 检查到一处只查找目标的引用和一处未命中时可创建的引用。入口的 `DataInitPreMemTable` 包含 `SiDataInitPreMem` 项，后者的函数指针指向条件创建例程。查找与创建分别抵达 IA32 PEI 服务表 `+0x30` 和 `+0x34`。原厂任务表给出了表名和任务项名。整份 `817b8ce3…` 映像的构建模块名仍未确认。 |
| `9faad0ff…`，平台 PE32 | Ghidra 回读显示，先查传入列表，再查当前 PEI 的列表。两侧均找到目标时，例程把源项的数据复制到现有目标项。任一侧未命中便跳过复制。 |

这些指令说明三个映像具备有条件地创建目标 HOB 的能力。确认某次冷启动实际执行了哪条路径并将哪份实例传给 DXE，需要匹配该次启动的原厂 PEI 调度及交接记录。本轮只读静态核对，详细的原厂调用关系和 DEPEX 另见[配套 PEI 回读](../pei/README.md)。

## 离线名称来源

工具标签取自本机 UEFITool NE alpha 69（2025-02-21）可执行文件。该文件内含 `:/guids.csv` 资源名及 GUID 与名称的 CSV 行。目录将 `c7d9baf4…`、`9faad0ff…`、`fe9af6aa…`、`02ba5cfc…` 依次标为 `SiliconDataInitPeim`、`FspmWrapperPeim`、`SiliconDataInitDxe`、`SiliconDataInitSmm`。`fd480a76…` 的条目为 `UsraProtocol`，`71202eee-5f53-40d9-ab3d-9e0c26d96657` 的条目为 `AmiTseSetupEnterGuid`。目标 HOB、`817b8ce3…` 与 `83e72b1e…` 在这个版本中均未检出名称。上述工具别名本身不能证明该模块在哪次启动中运行。[工具摘要与完整 GUID](review.json)

## 重放

在本目录运行以下命令。`$stock` 为原厂 0603 CAP 或含该 CAP 的 ZIP，`$extractor` 为 UEFIExtract NE alpha 75（2026-07-10），`$catalog` 为上述 UEFITool 可执行文件。两个工具须与报告内的 SHA-256 相符。省略 `--catalog` 可单独复核固件叶与二进制比较。

```powershell
python -B .\review.py $stock --extractor $extractor --catalog $catalog
```

`review.py` 使用板线的 `verify-stock.py` 校验输入，在工程的 `.tmp-codex/w890e-inputs0603/independent/` 临时展开原厂 CAP，退出时删除该次展开目录。它重放全镜像字面量扫描、FFS 归属、两个 `c7d9baf4…` 例程的字节比较以及可选的工具名称查询。手工反汇编结论可与相邻目录 `stock_pei.py` 的指令级核对互查。[离线复核程序](review.py)
