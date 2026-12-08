# 0603 板级 HOB 的 PEI 来源

原厂 ASUS Pro WS W890E-SAGE SE 0603 中有两个 FFS 身份、三个 IA32 映像包含创建 `7650a0f2-0d91-4b0c-923b-bdcf22d16435` 的条件路径。另一个平台 PEIM 负责在 FSP 和平台已有的匹配项之间传递数据。原厂 CAP 的 SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。

| 固件环境与 CAP 中的 FFS 偏移 | 原厂 FFS | 从本板代码回读的行为 |
| --- | --- | --- |
| FSP-M，`0x3b12f78`，IA32 TE | `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f` | PEIM 入口检查 PPI，按返回状态直接调用创建例程。例程通过当前 PEI 的 HOB 列表按 GUID 搜索，未命中时走到 GUID-extension `CreateHob` 并记录该 GUID。之后入口安装标记 PPI。 |
| FSP-M，`0x3b35df0`，IA32 TE | `817b8ce3-be6a-4726-bf4c-a6bf690614f2` | 入口遍历原厂 `DataInitPreMemTable`。其中的 `SiDataInitPreMem` 项经函数指针调用，找不到目标 HOB 时走到 `CreateHob`。同一映像中另有一处单纯查找目标 GUID。两个名称来自原厂任务表。 |
| 平台 PEI，`0x3e9ba38`，IA32 PE32 | `c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f` | 与 FSP-M 实例共用 FFS GUID，但映像、入口和 DEPEX 各有独立摘要或记录。本平台入口也能在自己的 PEI 服务上下文中条件创建该 HOB。 |
| 平台 PEI，`0x3ef1b70`，IA32 PE32 | `9faad0ff-0e0c-4885-a738-bab4e4fa1e66` | 源列表取自 `FspMemoryInit` 返回的 `HobListPtr`，目标列表取自平台当前 `GetHobList`。两次按 GUID 查找都命中时，代码从源项复制到目标已有项。缺少任一项时跳过本次复制。 |

两个 `c7d9baf4…` 入口检查的 PPI 和随后安装的标记均为 `4dde9cda-8293-4f96-8218-63ea375ad18e`。入口只在 `LocatePpi` 返回错误时进入上述创建例程。`817b8ce3…` 的八项合取 DEPEX 也要求这个 PPI。在相应 PEI 服务上下文内，可以据此约束正常调度的先后。要确定某次冷启动中最先成功创建 HOB 的组件，以及 DXE 最终接收的实例，仍需当次原厂 PEI 调度与交接记录。

检查器在通过摘要校验的 CAP 和可识别的 GUID-defined LZMA 段中发现 27 个通过头校验的 FFS2/FFS3 固件卷。共展开 43 份内容互异的 LZMA 段，检查了 149 个 PEI Core、PEIM 或组合驱动的 149 个可执行节。四个 IA32 映像含目标 GUID 字面量。检查器对这四个映像核对实际指令、直接与表驱动的调用关系、PI 服务槽和复制方向。动态组装的 GUID 不属于此次字面量扫描覆盖范围。

在本文件所在目录运行命令，将最后一个输入路径换成本地 0603 CAP 或含该 CAP 的 ZIP。Python 标准库即可运行。

```powershell
python -B .\stock_pei.py .\Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP
```

原厂 FFS 与可执行节的 SHA-256、各自的全部 PEI DEPEX、GUID 引用数量与判定结果见 [readback.json](readback.json)。使用 `--report` 可将同一内容写入指定 JSON 文件。
