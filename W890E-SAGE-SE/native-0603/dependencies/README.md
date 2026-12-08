# W890E-SAGE SE 0603 原厂 DXE 启动条件

`stock_dependencies.py` 从 SHA-256 为 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` 的原厂 CAP 中读取五个完整 FFS。脚本校验 FFS 身份、头校验和及文件摘要，递归展开 GUID-defined LZMA，解析 DXE DEPEX，并核对原厂 x64 代码对两个板级协议的查找和发布。逐项大小、SHA-256、DEPEX 后缀表达式及核对结果保存在 [readback.json](readback.json)。

| 原厂文件 | PI 调度条件 | 从原厂文件核对的行为 |
| --- | --- | --- |
| `899407d7…` Setup | 九个协议全部存在 | DEPEX 含 Variable Write Arch、Variable Arch、板级 `fd480a76…`、PI PCD、板级 `83e72b1e…`、HII String、HII Database、HII Config Routing、RNG |
| `b1da0adf…` AMITSE | 无显式 DXE DEPEX，按 PI 隐含条件等待所需架构协议 | 递归展开后有一个 PE32 和原厂 UI 名 `AMITSE` |
| `fe612b72…` AMITSESetupData | Freeform 数据文件 | 递归展开后有 FREEFORM_SUBTYPE_GUID 资源和原厂 UI 名 |
| `fe9af6aa…` | PI PCD | 从标准 HOB list 配置表查找板级 GUID-extension HOB。匹配后进入含 `InstallProtocolInterface(83e72b1e…)` 的路径。搜索到表尾时返回 `EFI_NOT_FOUND` |
| `56d60ee4…` | PI PCD 和板级 `83e72b1e…` | 调用 `LocateProtocol(83e72b1e…)`。原厂入口包含 `InstallMultipleProtocolInterfaces(fd480a76…)` |

本板生产者要求的 GUID-extension HOB 为 `7650a0f2-0d91-4b0c-923b-bdcf22d16435`。继续走原厂路径需要由本板匹配 0603 的 PEI/硅初始化环境交付该 HOB，随后让两个原厂 DXE 按其 DEPEX 调度。已检查的本地构建输入提供通用 OVMF CODE/VARS。PI 调度条件本身不能给出当前 Setup 页面或管理员会话，启动返回值和浏览器就绪状态由虚拟机探针另行记录。

从本文件所在目录运行下列命令，将固件路径换为原厂 CAP 或内含该 CAP 的 ZIP。省略 `--report` 会输出到标准输出。

```powershell
python -B .\stock_dependencies.py .\Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP
```

虚拟机测试程序可导入 `stock_files(path)`，从内存取得经过完整哈希校验的五个原厂 FFS。脚本兼容本地板线的 `verify-stock.py` 和公开检出中的 `0603-menu/verify-stock.py`。规范中规定了 DXE 缺省依赖的含义，EDK II 的 PI PCD 声明给出了本板 DEPEX 使用的标准 GUID。[PI DXE Dispatcher](https://uefi.org/specs/PI/1.8/V2_DXE_Dispatcher.html#empty-dependency-expressions) · [EDK II PiPcd.h](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/PiPcd.h)
