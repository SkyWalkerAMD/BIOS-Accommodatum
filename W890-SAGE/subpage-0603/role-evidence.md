# A5710 0603 子页的本地管理员身份

原厂 AMITSE 持有交互登录的原始比较结果。此次检查未找到能让独立 ConfigAccess 查询当前本地 Administrator 的受支持接口。原厂 Security 的 A5710 题号为 `0x17/0x18`，它们操作原厂 Administrator/User 密码。管理 Ai Tweaker 独立密码时，策略通过 `W890_SERVICES.is_administrator` 判断当前身份。子页驱动已把自身实际发布的 HII 句柄交给策略，最终提取件在管理员查询处返回拒绝。原厂星号输入控件已经单独回放，其分阶段回调仍须与子页策略连接。[子页初始化](counter.c) · [策略调用](../oem-integration/policy.c) · [输入回放](dialog-evidence.md)

## 本轮检查

输入取自 ASUS Pro WS W890-SAGE 原厂恢复 ZIP。CAP SHA-256 为 `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e`。Setup FFS 为 `899407d7-99fe-43d8-9a21-79ec328cac21`，PE SHA-256 为 `2f9676d9925eaa8d18c006ad4ef9ddaae362734b9a1f4e32089f18cd3caa9b75`。AMITSE FFS 为 `b1da0adf-4f77-4070-a88e-bffe1c60529a`，PE SHA-256 为 `ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7`。下表引用的 RVA 均相对这个 A5710 AMITSE。

| 检查 | 本板观察 |
|---|---|
| `SystemAccess` 缺失 | 执行原厂 AMITSE `0x85042` 至 `0x85095` 的显示准备分支以及它自己调用的函数。EFI 服务记录桩让 `GetVariable(SystemAccess)` 返回 `EFI_NOT_FOUND`。原厂代码随后对同一变量调用一次 `SetVariable`，属性为 `EFI_VARIABLE_BOOTSERVICE_ACCESS`、长度为 1、值为 0。改为 `EFI_ACCESS_DENIED` 后写入次数为 0。两个场景都没有执行登录，记录桩没有把变量写到任何机器。值 0 在没有观察到管理员登录的情况下就能产生。 |
| AMITSE 的结果通知 | 静态核对原厂口令提示中比较结果的去向。`0x693f2` 调用比较函数。成功分支在 `0x694f2` 按配置掩码换算权限，可能将非零结果 1 映射为 2。AMITSE 按换算后的结果选择通知，`0x10cb0` 安装并撤销空接口。通知携带的内容不足以标识这次匹配的密码槽和仍活动的登录实例。这里读取的是原厂代码，没有向原厂比较函数提交口令。 |
| 固件已发布的候选服务 | 原厂 AMITSE 提供 GUID `57e61629-63a2-4241-b2e9-b74c5c23f8cf`。本板服务表第五项把本次调用的输入交给与本地交互相同的比较函数。它能检验调用者重新提供的输入。该方法没有读取之前控制台登录的身份。 |
| 标准 UEFI 用户接口 | 查找 `EFI_USER_MANAGER_PROTOCOL` 和 `EFI_EVENT_GROUP_USER_PROFILE_CHANGED` 的完整小端 GUID。原包和识别出的压缩流共 47 份，识别出 27 个有有效头校验的固件卷。按代码 FFS 内容去重后，共扫描 597 份 PE32 和 30 份 TE，两个 GUID 在扫描的可执行文件中均无连续字节命中。这个检查只能覆盖常量以完整 GUID 存放的情形。HII 的标准 ConfigAccess.Callback 声明中也没有本地登录角色参数。[EDK II 用户信息定义](https://raw.githubusercontent.com/tianocore/edk2/master/MdePkg/Include/Protocol/UserManager.h) · [UEFI ConfigAccess 定义](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html) |

既有原厂 `0x271E` 回放从 `AMITSESetup` 读取原厂密码安装状态。该状态只说明原厂密码槽是否有记录。策略测试里的 `current_role` 或 `admin` 由测试所有者提供。这些证据各自覆盖对应的状态显示、策略或失败处理。退出 ASUS Setup 后的重新认证和实板冷启动仍须在原生身份与导航接通后验收。[原厂回放](../oem-integration/factory-session.md) · [子页策略测试](qa_owner.c)

## 维护方提供的最小身份接口

请提供 A5710 0603 本地 AMITSE 登录所有者已经实现的角色查询接口声明及对应发布或链接目标，或同版认证成功和会话撤销回调的可构建扩展片段。调用者需要在打开每个遮蔽框时和提交凭据前，分别确认属于同一活动本地会话且实际角色为 Administrator。User、未认证、登录已结束或被另一登录替换时应能区分。接口可以返回所属会话的标识，或由所有者在该动作完成前保证同一实例并通知失效。无需原厂密码、私钥或现场变量内容。

收到材料后的首个验收是以原厂登录建立 Administrator 和 User 两个会话，在同一子页分别观察真实所有者的判断。管理员可打开输入，User 和未登录时零写入。管理员在输入期间身份失效时，提交前的复核应拒绝此次写入。整包刷写和断电验证由板主执行。
