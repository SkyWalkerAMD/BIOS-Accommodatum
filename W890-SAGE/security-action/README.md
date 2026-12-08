# A5710 0603 的 Security ACTION 计数对照

在 ASUS Pro WS W890-SAGE 原厂 AMITSE 的 ACTION 控件上送一次 Enter，原厂 Setup 依次分派 `CHANGING` 和 `CHANGED`。测试注册的回调只在 `CHANGING` 增加计数。分别在两个阶段返回时读取计数，得到 **1、1**。随后两次普通重绘都保持 1。**新题的登记由测试程序发起。** 原厂 Security 表单仍有 15 个控件，启动登记的 353 项仍无 `0x70F2`，目前没有修改版 CAP。[给固件维护方的技术请求](maintainer-request.zh-CN.md) · [逐事件回读](counter.json)

## 谁执行了什么

| 环节 | 本板实际执行及可验证的边界 |
|---|---|
| 表单及启动 | 从原厂 A5710 0603 CAP 提取 Setup、AMITSE、AMITSESetupData。Setup 发布原厂 HII 并在同一驱动句柄安装 ConfigAccess。回放执行原厂发布后的三个逐题初始化器，依次登记 33、327、353 项。注册前的对照也给同一独立控件送一次 Enter，两个阶段都返回 `EFI_UNSUPPORTED`，计数为 0。 |
| 测试注册 | 宿主测试调用已在本板原始 PE 中核对的模块内登记函数。原厂 Setup 在回放 RAM 中增加第 354 项，其余绑定逐项一致。目标是只能在该回放中调用的 Python 计数回调。尚未取得使本板 Setup 在正常启动时登记该题的构建目标或受支持的等效接口。 |
| 选中与重绘 | 测试提供一个独立的类型 27 控件和一次 Enter 事件。原厂 AMITSE 执行完整的控件按键方法，经 HII 句柄找到 Setup，两个阶段都由同一 Setup 回调分派并成功返回。首次绘制和后续两次重绘均执行原厂控件绘制方法，每次清空内存字符区后都读回完整的“设置或更改 Ai Tweaker 密码”，没有分派选题。 |
| 菜单资源与密码 | ACTION 和中文串取自现有审查 HII，测试提供字符串服务、字宽和字符缓冲。末尾回读确认原厂发布的 HII 和原厂页面目录字节完整。整页原生菜单可见性、启动登记和实际管理员登录均未验证。此次计数试验对独立凭据读取 0 次，`SetVariable` 调用 0 次。 |

计数试验从 A5710 自己的字节取得表单、控件类型和处理代码。对照的 A5709 SE 单动作工程也由测试程序调用注册入口。发布前，最新 main 又出现一条历史 OVMF 加载器线索。定向复查四个旧板线证据 ZIP 和通用组件 ZIP，所查加载器只在 SE 证据包中出现。从加载器偏移 3,072 读出的完整 AMITSE 为 1,073,664 字节，摘要与最后一次历史构建相同。逐份核对四次构建的原始 AMITSE 输入，4/4 匹配 `$FID A5709` 原件（`43f80bf7…`），0/4 匹配 `$FID A5710` 原件（`ef8e27f2…`）。其余旧材料沿用起点记录。[SE 对照的注册发起方](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/b7bd02e11177674d5ff7b0194dcb4c20521d1f5b/W890E-SAGE-SE/native-change-0603/README.md) · [加载器及构建来源](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/blob/521a962e1aad689e70c2958fc2ab2ae28ccc16a3/W890E-SAGE-SE/history-0603/README.md) · [本板来源排查](../source-search/README.md)

现有改密库由 `test_owner.c` 发起调用，其测试会话提供角色和 A、B、确认 B 三次输入。实际管理员会话和原厂可取消的遮蔽输入仍待接入。普通入口和左右页签在显示 Ai Tweaker 前使用 `W890SageAiTweakerCredential` 的集成也待完成。本轮沿用 44 项库检查、37 组 VM 回归与异板拒绝记录。另用同版本、同大小的 A5709 CAP 运行本次程序，程序在板型摘要检查处以 1 退出。原厂阴性回放重跑后与起点报告逐字节相同。更新入口为板载 USB BIOS FlashBack，原厂恢复件单独保存在本板 `baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP`。[两端既有执行记录](../oem-integration/factory-session.md) · [原厂恢复包摘要](../baseline.json)

## 离线复现

在 F 盘工程根目录运行，使用板线已有的 x64 Python、pefile、Capstone、Unicorn 和 edk2-basetools。纯公开检出使用其 `W890-SAGE` 目录，并将 `$stock` 指向本板原厂 ZIP。[依赖版本](../oem-integration/factory-session.md#复现) · [UEFI ConfigAccess 回调阶段](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html#efi-hii-config-access-protocol-callback)

```powershell
$board = Join-Path $PWD 'local/tracks/W890-SAGE'
$work = Join-Path $PWD '.tmp-codex/W890-SAGE/reproduce-counter'
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $work 'tmp'
$null = New-Item -ItemType Directory -Force $env:TEMP
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:UV_CACHE_DIR = Join-Path $work 'uv-cache'
$env:PIP_CACHE_DIR = Join-Path $work 'pip-cache'
$stock = Join-Path $board 'baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP'
python -B "$board/security-action/check_counter.py" --stock $stock --report "$work/counter.json"
Get-FileHash -Algorithm SHA256 "$work/counter.json","$board/security-action/counter.json"
```

预期结果 JSON 的 SHA-256 为 `48cbc40a4d8035ef298a974d5fa09ecf6e572059be0d8138434b6fc6c66b55a6`。[本目录文件校验清单](SHA256SUMS.txt)
