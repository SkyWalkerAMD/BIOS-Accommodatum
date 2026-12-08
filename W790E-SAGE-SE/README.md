# ASUS Pro WS W790E-SAGE SE

| 版本 | 交付 | 验证状态 |
| --- | --- | --- |
| 1904 NATIVE12 | [完整内部未签名审查镜像](W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip?raw=true) | 四次独立 OVMF 启动覆盖改密、清除后冷启动及重新登记。ASUS 原生 Setup、真实 NVRAM 和 FlashBack 接受待实机验收。 |
| NATIVE13 | [RAMTEST09 EFI、NOFLASH ISO 和 Provider15](W790E-SAGE-SE-NATIVE13-TEST-COMPONENTS.zip?raw=true) | 三项测试组件的 SHA-256 已逐一核对。 |
| 2003 原厂 | [移植评估](validation-20261208/stock-2003/README.md) | 已核对原生 HII、出厂变量和 DXE 固件卷。2003 的改密镜像尚待集成。 |

2026-12-08 的验证报告包含密码冷启动、关机快照、原生菜单、拒写测试及完整复现命令。[验证报告与复现命令](validation-20261208/README.md) · [验证文件 SHA-256](validation-20261208/SHA256SUMS.txt)
