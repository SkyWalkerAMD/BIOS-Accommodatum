# ASUS Pro WS W790E-SAGE SE 2003 移植评估

本轮从 SE 原厂 2003 CAP 读出 Setup 表单、NVAR 出厂默认值和 DXE 模块。与同板原厂 1904 逐项对照后，两版 Setup 表单包相同，Setup 和 AMITSE 的可执行代码均有变化。1904 的表单识别结果可用于 2003 的静态核对，2003 的运行时回调归属、页面导航、保存路径和变量写入仍需单独验证。2003 交付物为只读检查脚本与结果，尚无集成改密镜像或实机测试记录。[完整结果](assessment.json)

## 本轮读到的 2003 数据

| 项目 | 结果 |
| --- | --- |
| 原厂输入 | ZIP SHA-256 `d093fb2a045633eb7285a45606ea1548d9250982e266f7480193296ed8231845`。CAP 为 67,112,960 字节，SHA-256 `a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4`。 |
| Security | 由 Setup PE 的 HII 资源读出 FormSet `7b59104a-c00d-4158-87ff-f04d6396a915`。Security 表单为 `0x271e`，含管理员和用户各一个 ACTION 和一个 PASSWORD。NATIVE12 的管理问题 ID `0xffe0`、`0xffe1` 在这份原厂 Setup IFR 的问题声明中均空闲。 |
| Ai Tweaker | 本地 REF 从 `0x2710` 指向根表单 `0x2714`。沿同一 FormSet 的本地 REF 可达 26 个表单，共 1,986 条问题描述。其中 1,953 条引用 OCMR，3 条引用 SocketMemoryConfig，另有 30 条 VarStoreId 为零。统计包含导航与条件控制下的描述，树内 PASSWORD 操作码为 0。实际可见页、原生顶栏、收藏和快捷键路由仍待运行验证。 |
| 原生提示 | AMITSE 的 en-US HII 资源有字符串 `Enter AiTweaker Password`，Token 为 `0x45`。触发条件及关联回调仍待验证。 |
| 变量 | IFR 的 `Setup`、`AMITSESetup`、`VARSTORE_OCMR_SETTINGS_NAME`、`SocketMemoryConfig` 均与 StdDefaults 记录按名称、GUID 和数据体长度对应。依次为 604、81、26,681、1,392 字节。主 NVAR 与嵌套卷外部默认文件内的 StdDefaults 记录逐字节一致。33 个出厂默认名称中没有以 `AiTweakerPassword` 开头的记录。2003 启动时接受独立变量的命名空间、属性和写后读回仍待验证。 |
| 集成位置 | 从 2003 自身 FV 扩展头识别外层 DXE 卷及其 LZMA 子卷。Setup、AMITSE、PasswordSupport 均归属该子卷。外层卷尾连续擦除区为 1,441,456 字节，内层为 256 字节。外层容纳独立 Provider 是候选位置，压缩后布局、DXE 实际调度及固件接受仍待验证。 |
| 依赖 | 2003 Setup 的 DEPEX 包含 10 个以 AND 连接的协议条件，能辨认出 Variable Architectural、Variable Write Architectural、HII Database、HII String、HII Config Routing。原厂 CAP 结构确认了这些依赖的声明。 |

## 与同板原厂 1904 对照

两版 Setup 的表单包 SHA-256 均为 `903e562377845097ed9adc842dc66fdb9e31196fe85108d959c5117eb4c2f67e`，四组变量的 ID、GUID、名称和声明大小一致。PasswordSupport 的 PE 相同。Setup 和 AMITSE 各自的 PE 及 `.text` 摘要均改变，移植时需要以 2003 自身代码重新建立浏览器会话和 ConfigAccess 回调绑定。

| 2003 原厂模块 | PE32 内容 SHA-256 |
| --- | --- |
| Setup | `7bd6744310d554bbaea2f07eee2a7479687eb1ba85b9139d43186ab7314e7ab1` |
| AMITSE | `9ac97088dbbec397a73a198154f3a02e57b2587a9116b7e5c651df67dd4511c6` |
| PasswordSupport | `28e7578683755a26027bb1a0e171e1895a7ce46a4ad2d261fc1c8b34d957b3c4` |

## 复现

需要 Python 3.11 或更高版本。从本说明所在目录运行 PowerShell。在 F 盘工程的 `.tmp-codex/W790E-SAGE-SE/stock-2003/inputs` 放入本板两份原厂 ZIP。脚本也接受从对应 ZIP 提取的 CAP，只在内存中读取固件。

```powershell
$project = git rev-parse --show-toplevel
$work = Join-Path $project '.tmp-codex/W790E-SAGE-SE/stock-2003'
$env:TEMP = Join-Path $work 'tmp'
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
$stock2003 = Join-Path $work 'inputs/Pro-WS-W790E-SAGE-SE-ASUS-2003.zip'
$stock1904 = Join-Path $work 'inputs/Pro-WS-W790E-SAGE-SE-ASUS-1904.zip'
$result = Join-Path $work 'assessment.json'
python -B .\assess.py --capsule $stock2003 --compare-1904 $stock1904 --out $result
if ($LASTEXITCODE -ne 0) { throw 'Firmware assessment failed' }
Get-FileHash -Algorithm SHA256 -LiteralPath $result
```

完整结果的 SHA-256 为 `2756b2f2b58470299dc58b3162b103d6c0b101156e37b9f0d923033192ee8a4e`。独立核对 2003 时可仅运行 `python -B .\assess.py --capsule $stock2003`。本轮直接读取 2003 CAP 的结果与 ZIP 方式的 `stock_2003` 对象一致。将 2003 CAP 传入 1904 对照参数的反例也已运行，脚本因 SHA-256 不匹配退出。

## 独立提取交叉核验

本轮另用 UEFIExtract NE A75（Windows，SHA-256 `e372554c8ec1c8f1ad123d739072eb699cf011d12d2d71954bcdb63c79812fb0`）从同一 CAP 提取三份 PE、两份 DEPEX 并逐个核对摘要。A75 的整片报告确认了模块的父子卷关系、两个卷的尾部空间，以及四组 NVAR 在三个 StdDefaults 副本中的名称、GUID、数据长度和 CRC32。报告未列出 NATIVE12 Provider 的 FFS。A75 对原厂镜像另有 CPD 长度调整等解析提示，交叉核验范围为上述项目。

在 F 盘工程 `.tmp-codex/W790E-SAGE-SE/stock-2003` 下的空目录放入原厂 2003 CAP，从该目录运行已加入 PATH 的 A75。Windows 版整片报告的 SHA-256 为 `03f21ccf4041763b5f8bc6b83ff644a2337c5f113b7203442ec324128fe6364d`。

```powershell
$cap = 'Pro-WS-W790E-SAGE-SE-ASUS-2003.CAP'
$setup = '899407D7-99FE-43D8-9A21-79EC328CAC21'
$tse = 'B1DA0ADF-4F77-4070-A88E-BFFE1C60529A'
$pwdSupport = 'AF1450C2-70DE-44D5-80B1-B90D44277990'
UEFIExtract.exe $cap report
UEFIExtract.exe $cap $setup $tse $pwdSupport -o Setup AMITSE PasswordSupport -m body body body -t 10 10 10
UEFIExtract.exe $cap $setup $pwdSupport -o SetupDep PasswordDep -m body body -t 13 13
Get-FileHash -Algorithm SHA256 -LiteralPath "$cap.report.txt",'Setup/body.bin','AMITSE/body.bin','PasswordSupport/body.bin','SetupDep/body.bin','PasswordDep/body.bin'
```
