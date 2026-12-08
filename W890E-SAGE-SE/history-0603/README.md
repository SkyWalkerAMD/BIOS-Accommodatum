# A5709 0603 历史改版与 Security 选中项复核

在 SE 开发档案的 OVMF 加载器里找回了完整的 `AMITSE.Static05.DEVELOPMENT.pe`。用该模块和原厂 0603 在内存中复现了 2026-11-08 的整包，SHA-256 命中当时的构建记录。它包含独立密码登记、Security 菜单回调和 Ai Tweaker 入口验证代码。此次又修正了旧源码在提交前对选中项的复核。平台管理员登录的接入仍缺一处，因此本目录交付源码和离线验证，没有新版 FlashBack 候选。[逐项验证结果](validation.json) · [历史候选与原始位置](survey.json)

## 找到的镜像与工程

以 `b7bd02e11177674d5ff7b0194dcb4c20521d1f5b` 为本板基线。下表中的本地路径以本项目或其父目录为起点。

| 实查位置 | 能核实的结果 |
| --- | --- |
| `local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip` | 包内 `analysis/aitweaker_lock/lock_w890_sage/packaging05/loader_build/W890-PE-Loader.PACKAGING-ONLY.efi` 的文件偏移 3072 处保留了整个 1,073,664 B 的 AMITSE。PE、链接图及 26 个编译输入均与同一次构建匹配。 |
| `local/BIOS/W890E-SAGE-SE/analysis/aitweaker_lock/lock_w890_sage` 及旧 `W890_SAGE_0603` | 找到了真实的 `integration05/build_aggregate.py` 和 `packaging05/compose_aggregate.py`。迁移后的 `analysis/workstation_20261008/W890_SAGE_0603` 仅留两个结构头文件。四份打包记录均注明当时没有保存 CAP，只有最后一份在本次逐字节复现。 |
| `../BIOS-Parametrorum-Praedefinitorum/bios_raw`、`work`、`local/BIOS-firmware`、恢复目录 | SE 的 CAP、ZIP 成员、64 MiB SPI 和 48 MiB BIOS 区与原厂对应字节完全一致。三个展开的 DXE 片段也匹配。相邻 W890-SAGE 的内部板号为 A5710。发现的 SE 0507 文件名来自原厂目录引用。 |
| F 盘旧目录、迁移记录、相关项目、嵌套归档及独立 Git 检出 | 在 `F:/OpenAI/Codex` 枚举 479,056 个路径，索引 1,223 个不同归档、201,267 个成员，按固件 ID、完整摘要、嵌入模块及构建记录筛选。复核相关 Git 历史、reflog、无引用对象和独立 bundle。对话归档的旧路径未带回另一份可验证的保护版镜像。具体覆盖和例外见清单。 |
| GitHub 两个 BIOS 仓库及参数仓库 | 交付库检索时只有 main，无标签或 Release。旧研发库的 `local-bios-progress-20261115` Release 有 9 个附件。SE 固件 ZIP 和测试组件 ZIP 的 GitHub 摘要分别匹配本地副本，前者含原厂 CAP，后者含测试 EFI。参数仓库的 main、标签及 Releases 也已核查。[研发仓库历史源码](https://github.com/SkyWalkerAMD/BIOS/tree/55c47ed4e4fe004a0347f5ef50abbd559d586684/W890E-SAGE-SE/analysis/aitweaker_lock/lock_w890_sage) · [历史 Release](https://github.com/SkyWalkerAMD/BIOS/releases/tag/local-bios-progress-20261115) |

## 哪个菜单登记，哪个入口验密

| 回读对象 | 登记、入口及身份的证据 |
| --- | --- |
| 历史整包 | 67,112,960 B，SHA-256 `ff285c0d10fe75f5909f924c06e7062a9c3356814956fc764f631aa7c54b6c02`。内部 `$FID` 为 A5709/0603。再次解包得到原厂 Setup 和找回的 AMITSE，其他 472 个内卷 FFS 和 7 个外卷 FFS 保留。 |
| Security 登记 | 在 AMITSE 中，`i05_services` 绑定 Runtime02 和原有 Setup HII 所有者的 ConfigAccess。解析前的发布路径进入 `mp_native_publish`。执行找回的 PE 中的 `w890_security_insert`，给它原厂 Forms 和六个测试字符串编号，解析输出可见 Security `0x271D` 上各一个 `0xFFD0 / 0xFFD1 / 0xFFD2`。原厂 Setup 本身的静态 Forms 里没有 `0xFFD0`。 |
| 凭据路径 | 历史 `0xFFD0` 的 CHANGING 经 `mp_callback → mp_call_provider` 到 Runtime02，未登记时提示新密码及确认，调用 `ap_set_password`。持久化使用 `AiTweakerPasswordW890V1`，GUID `7aa1505b-ef11-4c41-9002-427f826903e6`，128 B、`NV | BS`，写后逐字节读回。旧版该动作为登记和改密两用。 |
| Ai Tweaker 入口 | 原模块的分类函数将 `0x2713` 判为受保护页。导航 `n05_check` 在需要鉴权时经实际 provider 表指针调用 `w890_provider_request`，再经提示和 `ap_unlock` 核验同一密码核心加载的记录。已从 PE 解码 17 个调用位置及间接目标。[模块读取代码](verify_history.py) · [执行原始菜单函数](menu_readback.py) |
| 新单动作和原厂权限 | `b7bd02e` 的单动作库要求已有凭据。其原厂分派到 `w890_menu_callback` 的测试路径已验证。历史镜像中的 `mp_callback` 仍通向旧 provider。原厂口令比较和结果通知两段代码与恢复件相同，匹配的密码槽与最终有效权限可以不同。有效权限 2、`SystemAccess`、`SetupEnter` 均不能单独标识这次 Administrator 登录。[认证分支及原厂注册范例](../owner-0603/README.md) |

## 本轮源码改动

补丁作用于旧工程的 `integration05/observer05.c`。在原生管理动作开始时保存当前应用、Security 页、页索引与唯一选中控件。再次核验时重新读取当前帧的选中控件。失去选中、出现两个匹配或页面被替换，会撤销本次动作。Runtime02 写前读原变量之后还调用 `host_active`，本补丁让它在管理动作期间再次核验同一票据。普通浏览和合法的同页重绘均有对照用例。[源码差异](observer-selection.patch)

用归档中的生成器先逐字节复现旧 `observer_static05.c` 的文本内容（统一行尾），再应用补丁、重新生成并编译该完整源文件。宿主检查执行生成源码里的进入、复核、退出函数，以及旧 Runtime02 的实际持久化函数。测试替身提供帧内存、变量 I/O 和页面身份。相同 15 项里旧源码通过 7 项，新源码通过 15 项。保持选中时写一次并读回，写前读取期间改选时写零次，保留原记录。[复现程序](check_selection.py) · [检查用例](selection_cases.c)

## 验证边界与最小缺项

| 执行环境 | 实际结果 |
| --- | --- |
| 恢复的历史 PE | 执行了原始菜单生成和页面分类函数。历史 OVMF 测试重新运行通过 8 项，实际执行两次 LoadImage 和 UnloadImage，目标 AMITSE 的 StartImage 次数为零。 |
| 改密组件 | 既有 131 项宿主和两次 OVMF 的 25 项检查；22 项身份及选题失效检查；另三次 OVMF 共 78 项。测试程序提供身份、导航和按键。覆盖 A/B/B 只写一次、重进与重新启动后拒 A 接受 B，以及错 A、B 确认不符、Esc、明确拒写时保留 A。独立密码核心 1,844 个断言通过，另复编 5 个历史 UI/观察器对象。 |
| 本板历史记录 | 有原厂 Setup 页面材料和从原厂 Boot Override 取得的只读采样，后者记录表单 `0x2719`，密码写入 0 次。现有记录中未见这份历史改版在实板上登记、进入 Ai Tweaker 输 A、修改为 B，或经物理断电验收。 |

**最小缺项是一份与 A5709 0603 匹配的原厂登录接口声明及调用样例，或提供同等信息的 AMITSE 源码片段。** 它需让 Security 的所有者取得这次真正命中的 Administrator 槽和当前登录实例，并在注销、重新登录或切换用户时失效。旧目标的 `native_visit` 来源是浏览器循环；它能区分浏览器访问，不能指认登录者。单动作库 `W890_SETUP_OWNER.visit` 中的已认证管理员及登录实例目前仍由测试程序提供。拿到这一处绑定，才有依据沿已找到的菜单所有者和导航目标接入单动作库，交付只改已有密码的新整包。

## CAP、签名与复现

历史整包的 RSA-2048 PSS/SHA-256 固件密钥证书验证通过，原厂负载签名对修改后的内容验证失败。FlashBack 的实板受理和断电验收均无记录。原厂恢复文件为 `local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP`，SHA-256 `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1`。历史 CAP 只在内存中回读。本地 `review/history-0603/AMITSE.Static05.DEVELOPMENT.pe` 用于审查。

从 F 盘工程根目录执行一条命令可重做 PE 提取核对、菜单生成、OVMF 加载、选中项修补前后对照和完整历史容器回读。使用本机已有的 Python 3.11+、Unicorn、pefile、Capstone、cryptography、Zig 0.14.1、QEMU/OVMF 和构建记录中的 liblzma，各自的位置可传给脚本。独立公开检出的脚本可用 `-InputsRoot` 指向存有本地输入的工程。

```powershell
.\local\tracks\W890E-SAGE-SE\history-0603\check.ps1
```
