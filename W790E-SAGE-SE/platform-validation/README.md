# Pro WS W790E-SAGE SE 平台验证

1904 的后续验证已重建完整 NATIVE12 审查件、检查两层签名，并在原生 Setup 的同一 HII 句柄上观察到两个独立密码动作。下方命令同时核对这次重建的组件摘要、同句柄观测和四次冷启动记录。[1904 重建与授权状态](../capsule-1904/README.md)

| 固件 | 本轮观察到的原厂行为 | 本轮口令验证 |
| --- | --- | --- |
| 1904 NATIVE12 | AMITSE 读回本板 ECAM；四项 Setup 协议全部到达；BDS 通知后，Setup 发布带原生 ConfigAccess 的 Security 表单。TCG 中，CPU 功率单位读取为零，菜单未完成交互初始化。 | 四次冷启动重跑 238 项。A/B 原生菜单操作、密码动作成功后的 F10 普通设置保存失败、断电读回均待验。 |
| 2003 原厂 | 从本版 CAP 回读 PCD、两个 IA32 PEIM、菜单和 DXE 提供者。混合架构 VM 中四项 Setup 协议和 PasswordSupport 的启动依赖均已注册。 | 从原厂 HII 资源验证 Administrator/User 控件；独立测试程序经自己的 ConfigAccess 设 A、授权改 B，并在第二次启动验证 A 拒绝、B 有效。 |

两版的原厂镜像、FFS、PE/TE、PCD 数据及测试结果分别记录。复现命令和证据类型见各板版报告。[1904](../platform-1904/README.md) · [2003](../platform-2003/README.md) · [交付文件 SHA-256](SHA256SUMS.txt)

历史基线为 [ba967f6](https://github.com/SkyWalkerAMD/BIOS-Accommodatum/commit/ba967f673bfa351ad9e0169d2e38fc2792550b66)。实板验收沿用原表，原 BIOS 签名、实机刷写和断电均未在本轮执行。[一页实板验收表](../native-path-1904/1904-board-acceptance.pdf)

从公开检出根目录执行 `python -B W790E-SAGE-SE/platform-validation/verify.py` 可逐件核对摘要及报告中的验收点。
