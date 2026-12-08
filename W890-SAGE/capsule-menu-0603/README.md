# Pro WS W890-SAGE 0603（A5710）菜单整包离线审查

[A5710-0603-MENU-OFFLINE-REVIEW.CAP](A5710-0603-MENU-OFFLINE-REVIEW.CAP) 共 **67,112,960 字节**，SHA-256 为 `64ead0bce1220f0a67d7b0b87c0f0df90341652f9bff2ee9819195881029ad05`。功能进度停在 Setup 的逐题登记。一次 Enter 已送达 Setup，但没有处理函数接收 `0x70F2`。本文件仅供离线审查。USB BIOS FlashBack 受理、实板启动和密码行为均未测试。[逐项回读记录](readback.json)

## 从 CAP 回读

构建以普通 W890-SAGE 原厂 0603 ZIP 内的 CAP 为输入，核对 SHA-256 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。本地恢复包单独保存在板线的 `baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP`。审查件使用原厂镜像和已发布的菜单构建件，输入中没有现场 SPI 转储或密码变量。[原厂下载页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [菜单构建基线](../native-menu-0603/README.md)

封装器在原尺寸固件卷内替换 Setup 的 PE32 节和 AMITSESetupData 的页面数据。内层 497 个 FFS 的顺序一致，另外 495 个 FFS 逐字节相同。外层以 17,120 字节 PI 填充文件补足原压缩容器的位置。整包中物理区间 `[0x1841078, 0x1c7f980)` 之外的字节全部与原厂一致。解析器核对了 FFS 校验、内外卷头、块表及文件边界。[封装代码](build_review.py) · [整包验证器](verify_review.py)

独立工具 UEFIExtract NE A75 直接读取最终 CAP，按 FFS GUID 和节类型提取 Setup、AMITSESetupData 和 AMITSE。HII 再从提取的 Setup PE 资源中读出。分别比对所得字节，并用这些提取件重新解析菜单和执行选题回放。

| 最终 CAP 中的内容 | 字节 | SHA-256 |
|---|---:|---|
| Setup PE | 2,101,248 | `80c000ca76dc878f3cb7c30e8fe0a19ac5d8efecaff257d1d394dde388cf512f` |
| Setup PE 内的 HII | 1,743,323 | `9b004f26047f366d4291bb9527778457cd3c37d2bff44cbe8de55f359d8b1744` |
| AMITSESetupData | 981,208 | `a747572558f16477301ef31c05d47051bfb9c0b63932ed92da1354fa45bbbfe4` |
| 原厂 AMITSE | 908,288 | `ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7` |

Security 表单 `0x271D` 保留 15 个原控件。IFR 和 AMITSE 页面目录各有一个 `0x70F2`。新增标题为“设置或更改 Ai Tweaker 密码”和“Set or change Ai Tweaker password”。原厂 32,125 条 IFR 指令均通过比对。原厂 CAP 的 RSA-2048-PSS/SHA-256 密钥签名和负载签名均验证通过。审查件保留原厂头和密钥签名，修改后的负载签名验证失败，未重新签署。[签名、组件与表单明细](readback.json)

## 启动登记和 Enter 实测

在离线回放中，提取的 A5710 Setup 安装 ConfigAccess，并以同一驱动句柄调用 `NewPackageList` 发布 HII。宿主逐题登记已关闭。实际执行的三个原厂发布后初始化器向内部逐题登记函数（Setup RVA `0x7630`）分别提交 33、294 和 26 项。动态链共 353 项，编译分派表共 871 项，两者均无 `0x70F2`。浏览器从最终页面目录查到第 16 项并取得焦点。[执行记录与测试边界](check_callbacks.py)

| 输入 | 原厂 Setup ConfigAccess 的结果 | 命中新题处理函数的累计次数 |
|---|---|---:|
| 首次显示 | 无选题回调 | 0 |
| 一次 Enter 的 CHANGING | 到达 Setup RVA `0x2264`，返回 `EFI_UNSUPPORTED` | 0 |
| 同一次 Enter 的 CHANGED | 到达同一回调，返回 `EFI_UNSUPPORTED` | 0 |
| 第一次普通重绘 | 无选题回调 | 0 |
| 第二次普通重绘 | 无选题回调 | 0 |

这里记录的是观测到的调用次数。镜像中尚无新题的计数处理函数。宿主提供 UEFI 服务、内存中的页面对象、绘制条件和按键，回放范围为上述原厂例程。此前宿主显式登记后的一次 Enter 计数为 1，属于单独的分派对照。[宿主登记对照](../native-menu-0603/selection.json)

对原厂 Administrator `0x17` 和 User `0x18` 分别送一次 Enter，两者均由 AMITSE 原有密码控件接收（按键处理 RVA `0x78d64`，已绑定控件回调 RVA `0x230c4`）。各次打开星号密码框后送 Esc 取消，没有提交口令。Ai Tweaker 普通 REF 和页签公共选页路径均到达 `0x2713`，截至选页没有读取独立凭据。回放没有登录实际 ASUS 管理员，也未执行完整 BIOS 启动。[逐次事件](readback.json)

## 推进改密所缺的接口

需要一份适用于 **A5710 0603 Setup FFS `899407d7-99fe-43d8-9a21-79ec328cac21`** 的发布后初始化链接目标或正式扩展包，含以本次发布的 HII 句柄为 `0x70F2` 绑定 CHANGING 处理函数的接口声明、调用约定及链接输入。所有者分派表的生成规则也可满足这一要求。第一项验收是关闭宿主登记，用该目标自行注册计数函数，复测上表得到 `0 → 1 → 1 → 1 → 1`。[可转交维护方的完整请求](../security-action/maintainer-request.zh-CN.md)

当前 CAP 的原厂 Setup 尚未调用 `w890_security_action`。本板库在测试所有者下已覆盖 A 改 B、完整读回 128 字节及失败保留 A。原生管理员角色、可取消的密码输入和进入 Ai Tweaker 时读取 `W890SageAiTweakerCredential` 仍需在所有者内接入。44 项库检查和 37 组 VM 回归沿用既有记录。本轮另给整包构建器输入 A5709 0603 原厂 CAP，构建器在比对原包摘要时拒绝，未生成输出。实板退出重进、断电冷启动和 F10 行为尚待功能接通后验收。[密码库与失败用例](../oem-integration/password-change.md) · [测试所有者与原厂行为](../oem-integration/factory-session.md)

## 复现

在本地研发工程根目录使用下列命令。脚本在项目 `.tmp-codex` 内分别构建两份 CAP，对两份都执行独立提取、菜单解析、签名验证和原厂回调回放，并与这里发布的 CAP 和回读报告比对。

```powershell
python -B .\local\tracks\W890-SAGE\capsule-menu-0603\reproduce.py
```

在独立公开检出中，将 `$stock` 指向原厂 ZIP、`$extractorZip` 指向 UEFIExtract NE A75 Windows x64 压缩包，`$work` 指向 F 盘项目缓存。提取工具 ZIP 的 SHA-256 为 `20ff18208913d32c99e3b002717abeddaa3b6509ac62e6699e462b0f533be646`。本次使用 Windows x64、Python 3.12.14、pefile 2024.8.26、Unicorn 2.1.4、Capstone 5.0.7、cryptography 50.0.2 和 edk2-basetools 0.1.53。[本阶段文件摘要](SHA256SUMS.txt)

```powershell
python -B .\W890-SAGE\capsule-menu-0603\reproduce.py --stock $stock --extractor-zip $extractorZip --work $work
```
