# ASUS Pro WS W790E-SAGE SE

| 版本 | 交付 | 验证状态 |
| --- | --- | --- |
| 1904 NATIVE12 | [完整内部未签名审查镜像](W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip?raw=true) · [原生菜单报告](native-path-1904/README.md) · [一页实板验收表](native-path-1904/1904-board-acceptance.pdf) | 四次冷启动的 238 项回归通过。三个独立 OVMF 用例执行原 Provider 和 AMITSE，定位到 Setup 依赖及本板 PCD 缺项。原生菜单改密、清除和 F10 待实板验收。 |
| NATIVE13 | [RAMTEST09 EFI、NOFLASH ISO 和 Provider15](W790E-SAGE-SE-NATIVE13-TEST-COMPONENTS.zip?raw=true) | 三项测试组件的 SHA-256 已逐一核对。 |
| 2003 原厂 | [原厂路径及板级测试](native-path-2003/README.md) · [移植评估](validation-20261208/stock-2003/README.md) | 已核对 Security 所有者、平台密码回调、F10 保存路由，三种 OVMF 环境均有可复现停点。2003 独立 Ai Tweaker 密码仍待移植。 |

本轮新增文件及沿用审查包的摘要见[原生路径 SHA-256 清单](native-path-SHA256SUMS.txt)。基线 `40270c1` 的冷启动、变量快照及历史测试另行保留。[基线验证报告](validation-20261208/README.md) · [基线 SHA-256](validation-20261208/SHA256SUMS.txt)
