# ASUS Pro WS W790E-SAGE SE

| 版本 | 交付 | 验证状态 |
| --- | --- | --- |
| 1904 NATIVE12 手动设密和改密 | [PWW790SG.CAP](optional-password-1904/candidate/PWW790SG.CAP?raw=true) · [功能、签名与复现](optional-password-1904/README.md) · [一页实板验收卡](optional-password-1904/board-check.md) | 未登记时免密。原生 Security 支持登记、A 改 B 和凭当前密码清除。整包已回读。FlashBack 实板测试候选，受理待测。 |
| 1904 NATIVE12 历史基线 | [PWW790SG.CAP 候选下载](flashback-1904/candidate/PWW790SG.CAP?raw=true) · [FlashBack 核对结果](flashback-1904/README.md) · [完整内部未签名审查镜像](W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip?raw=true) · [构建、签署状态及原生菜单](capsule-1904/README.md) · [一页实板验收表](native-path-1904/1904-board-acceptance.pdf) | 源码重建与公开审查件逐字节一致。原生 Setup 同一 HII 句柄已读回两个密码动作，四次冷启动 238 项通过。固件内容签名失败，认证头签名通过。FlashBack 实板测试候选，受理待测。 |
| NATIVE13 | [RAMTEST09 EFI、NOFLASH ISO 和 Provider15](W790E-SAGE-SE-NATIVE13-TEST-COMPONENTS.zip?raw=true) | 三项测试组件的 SHA-256 已逐一核对。 |
| 2003 原厂 | [原厂路径及板级测试](native-path-2003/README.md) · [移植评估](validation-20261208/stock-2003/README.md) | 已核对 Security 所有者、平台密码回调、F10 保存路由，三种 OVMF 环境均有可复现停点。2003 独立 Ai Tweaker 密码仍待移植。 |

本轮新增文件及沿用审查包的摘要见[原生路径 SHA-256 清单](native-path-SHA256SUMS.txt)。基线 `40270c1` 的冷启动、变量快照及历史测试另行保留。[基线验证报告](validation-20261208/README.md) · [基线 SHA-256](validation-20261208/SHA256SUMS.txt)
