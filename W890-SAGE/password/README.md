# W890-SAGE 0603 独立密码核心

`w890_store_init` 把本板私有 UEFI 变量接到独立密码状态机。默认未登记时，进入 Ai Tweaker 前须从 Security 登记。已有密码时，每次改密和清除均要提供当前密码，即使本次已解锁 Ai Tweaker。产品前端还须从当前 Setup 会话取得密码管理权限。

| 持久状态 | Ai Tweaker 行为 |
|---|---|
| 从未登记，变量缺失 | 拒绝进入，可首次登记 |
| 已登记 | 本次访问凭正确密码进入。离开后再次进入须重新认证 |
| 已授权清除 | 持久化显式清除状态，下次启动可直接进入，重新登记后恢复保护 |
| 记录或属性损坏、无法读取 | 拒绝进入、改密和清除，须从实际存储重新初始化 |

核心接收 8–128 字节。配套虚拟机前端限定为 8–64 个可打印 ASCII 字符，输入缓冲由前端擦除。设置、更改和清除在管理操作确认时即写入。进入权限限于当前访问，错误认证触发 5 秒重试间隔。同一驻留实例会在退出和重入菜单时保留该间隔，重启或重载实例会重新建立计时状态。

## 本板变量与记录

变量名为 `W890SageAiTweakerCredential`，GUID 为 `f8cc3901-9791-5bd2-b99b-12f68c6b2168`。UUIDv5 的命名空间取自本板原厂 Setup 表单集 `7b59104a-c00d-4158-87ff-f04d6396a915`，名称输入为 ASCII 字节串 `ASUS Pro WS W890-SAGE/Ai Tweaker password/v1`。属性为 `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS`（3）。适配器只以这个名字和 GUID 调用 GetVariable、SetVariable。[原厂命名检查](verify_namespace.py)

128 字节记录包含魔数 `W890SPW1`、版本、启用标志、算法、迭代次数、递增代数、32 字节随机盐、32 字节 PBKDF2-HMAC-SHA256 校验值和覆盖前 96 字节的 SHA-256。新登记和改密使用 600,000 次迭代及新盐。摘要用于发现损坏，变量写入权限由固件环境决定。授权清除后记录保留代数，盐和校验值全部置零。

每次发起认证或管理操作先重读 NV，认证完成时再次核对。前端在受保护导航、编辑和 F10 写入前调用 `ap_can_enter`，每次放行须与当前 NV 一致。另一实例改密或重新登记后，先前已授权的实例会失去访问权限。

写入前检查当前记录与已载入状态一致。成功须同时具备 SetVariable 成功和逐字节回读一致。写入失败且回读证实仍为原值，返回 `AP_STORAGE_FAILED` 并保留旧状态。若实际状态无法证明，返回 `AP_CREDENTIAL_ERROR`，清除内存中的记录与授权。API 供单个驻留实例在应用层串行调用，所有凭据更新使用同一写入者。时钟使用本次启动的单调毫秒数，熵由平台的 EFI RNG 提供。[存储适配器](w890_store.c) · [状态机 API](password_core.h)

公用 C 算法取自同一工程 W890E-SAGE SE 的 `lock_w890_sage/password/core/`。`password_crypto.c` 保留原算法，两份源码统一为 LF 换行后的 SHA-256 均为 `2f020028d76e09f93fdfc23de24441a3e1359e9d8908d429b2daa5208934affb`。本板增加实际存储重核，调整了记录魔数和不确定写入的状态返回。新变量接口和命名检查使用本板证据。主机测试核对本适配器的每次变量访问。原厂 Administrator/User 的设置与登录行为需由运行原厂 Setup 的环境验证。

## 离线复现

使用 64 位 Windows、Python 3.11 或更新版本、Zig 0.14.1 以及该板原厂 0603 ZIP 或 CAP。从项目 F 盘的 `W890-SAGE` 目录运行，将工具及固件路径指向相应离线文件。构建中间件与子进程缓存保存在项目下指定的临时目录。

```powershell
$stock = Resolve-Path ./baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP
$zig = Resolve-Path ../tools/zig-x86_64-windows-0.14.1/zig.exe
python -B password/verify_namespace.py $stock
python -B password/test_core.py --zig $zig --stock $stock --scratch ../.tmp-codex/W890-SAGE/core
python -B password/test_stale_ui.py --zig $zig --stock $stock --scratch ../.tmp-codex/W890-SAGE/core/ui-live
```

测试编译生产 C 源，在两个目录生成零导入的同名 x64 主机测试 DLL，比较二进制，再用模拟 UEFI GetVariable、SetVariable、RNG 和时钟执行。Python 标准库独立核对派生值、记录头和摘要。测试口令和盐每次临时生成，结果只保留检查项和构建摘要。实测包含错误旧密码与访问代数、冷却期、改密后的新旧密码、清除、加载失败、写入中断及清除后重新登记。[核心验证结果](core-results.json)

第二项主机集成回归编译本板 EFI 应用的按键分派和表单门控。第一实例持正确旧密码改密时，第二实例已经解锁并编辑了示例设置。对第二实例分别发送子页面导航、编辑和 F10 保存，三种情况均返回主菜单、丢弃未保存的值，受保护设置的写入次数均为零。脚本也依次访问原厂表单图中的全部 27 个受保护目标，以及 Setup、Security、Advanced 和 My Favorites 四个公开页面，逐项检查初始状态、已登记但未输入密码、已授权清除的访问与编辑权限。[按键及表单访问回归](stale-ui-results.json)
