# A5709 0603 本地登录身份与失效时点

原厂 AMITSE 知道本次口令实际匹配的账户槽。Security 中的 `0xFFD0` 仍缺本次**本地登录成功的真实角色**，也缺在写入前判断**该次登录是否已失效**的依据。选中控件与凭据写后读回已有实现。继续使用 `9f690fd` 的完整离线审查件，该版本对身份未知的可写动作拒绝放行。[可直接转交维护方的请求](maintainer-request.zh-CN.md) · [原接口声明](../native-change-0603/change.h)

## 认证结果由谁提供

| 实际来源 | 从原厂 CAP 和审查 CAP 核对到的行为 |
| --- | --- |
| 本地 AMITSE 登录提示 | 原始比较结果区分未匹配、User 槽、Administrator 槽。通知发生在权限换算之后。有效权限 2 可以来自 User。通知发出时接口为空，接收方取不到原始槽位或本次登录实例。 |
| AMITSE 安装的另一组服务 | 其中一个方法也调用原厂比较函数，向调用方返回它**刚提交的输入**匹配的槽位。它没有读取当前控制台登录。另一份含相同接口 GUID 的 DXE 含 Redfish BIOS 代码。它确实定位了该接口，并通过同一方法表的另一项读取 BIOS 属性注册表。这条调用未产生可供 `0xFFD0` 使用的本地登录结果。 |
| SetupEnter 和 EFI User Manager | 上述 Redfish 相关 DXE 也有发布空 SetupEnter 的路径。匹配到 EFI User Manager 的另一份原厂 DXE 将该协议用于 Redfish 表达式求值。两者均未给出当前 ASUS 控制台登录者。 |

## 登录何时失效

0603 的实板采样共有 17 页，记录窗口位于退出 Setup 之后。本地登录成功、旧实例失效和 Security 写前复核的最小采样顺序见[只读观测方案](observation.zh-CN.md)。

同一 AMITSE 口令提示在失败和成功两条路径上都会发出 `AmiTsePasswordPromptExit`。原厂 DxeFrb 对提示开始、提示结束分别注册了回调。该事件只能说明提示已结束，尚未核实可覆盖注销、换用户和重新登录。原厂 Setup 的 5,134 个英语字符串包含退出或重置固件的选项，对程序所列账户退出词的匹配数为零。这项文字检查无法确定平台是否支持在 Setup 内换人。

恢复的 `integration05` 在浏览器最外层循环开始时分配 `native_visit`，在该循环退出时清零，另在 ExitBootServices 撤权。它们可以限定浏览器访问期限。未找到把这些期限与每次本地身份更换一一对应的调用契约。若有可信的登录成功及失效事件，拥有它们的板级组件即可分配实例编号，无需现成的 `login_id` 字段。[回读程序](check.py) · [机器可读结果](validation.json)

## 离线执行与实板范围

- 从两个 CAP 的内部固件 ID 核实 A5709 / 0603，分别展开 27 个固件卷，按完整 FFS 摘要去重，在各 577 个 PE32 节和 30 个 TE 节中核查指定接口 GUID。连续常量搜索用于定位可能的参与者。另对栈上构造的通知、实际调用方向和传参作了独立检查。沿用已有的 641 个源文件及旧镜像清点。
- 从独立检出重新运行 `selection-cap-0603` 构建。CAP、从中提取的 AMITSE 和验证报告均与基线逐字节一致。实际回读模块生成的 Security 表单只有一个 `0xFFD0`，在缺少身份提供者时拒绝可写动作。原厂 Administrator/User 登录代码沿用原版本。[整包构建与读回](../selection-cap-0603/README.md)
- 本轮复跑构建中的 14 个宿主场景。模拟管理员的 A/B/B 只写一次，逐字节比对 128 字节后才提示 `Done.`。User、未知身份、确认前注销、换人、重新登录或改选控件均写入零次，A 的记录逐字节不变。正向场景的身份由宿主提供。[逐场景结果](../selection-cap-0603/offline-review/validation.json)
- 本轮交付接口核查及维护请求。FlashBack 候选须等真实身份接入后再构建。现有离线整包的原厂载荷签名校验失败，固件公钥证书校验通过。届时由板上验收真实管理员改密、普通 User 拒绝、FlashBack 受理，以及退出整个 BIOS 和断电冷启动后拒 A、接受 B。

| 现有文件 | SHA-256 |
| --- | --- |
| [完整离线审查 CAP](../selection-cap-0603/offline-review/A5709-0603-SECURITY-OFFLINE-REVIEW.CAP?raw=true)，67,112,960 字节 | `8f66efba03fc601e97742a736f5520dec6853e1220645603fce5602f94b92e02` |
| 本地原厂恢复件 `local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP` | `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` |

## 复现

在本地项目根目录运行下列 PowerShell 命令。省略 `--archive` 可仅复查两份 CAP。标准库检查不运行固件口令比较器，也不访问实机变量。

```powershell
$b = 'local/tracks/W890E-SAGE-SE'
$review = "$b/selection-cap-0603/offline-review/A5709-0603-SECURITY-OFFLINE-REVIEW.CAP"
python -B "$b/login-owner-0603/check.py" "$b/recovery/0603/A5709.CAP" $review --archive 'local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip' --check "$b/login-owner-0603/validation.json"
```

在公开检出中，检查程序位于 `W890E-SAGE-SE/login-owner-0603/check.py`，接受同样的文件参数。
