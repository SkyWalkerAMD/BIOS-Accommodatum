# A5710 0603 原厂恢复件与 USB BIOS FlashBack

原厂恢复 CAP 单独保存在本地板线的 `baseline/recovery/A5710.CAP`。从同板原厂包 `baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP` 提取后，再次打开 ZIP 内件与恢复 CAP，逐字节比对全部 67,112,960 字节，一致。ZIP 中四个文件的 CRC 均通过，ZIP 的 SHA-256 与华硕为 Pro WS W890-SAGE 0603 列出的数值一致。[华硕 0603 下载页](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE)

| 原厂恢复件 | 字节 | SHA-256 |
| --- | ---: | --- |
| Pro-WS-W890-SAGE-ASUS-0603.ZIP | 19,883,441 | `4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346` |
| ZIP 内 Pro-WS-W890-SAGE-ASUS-0603.CAP，以及独立存放的原厂 A5710.CAP | 67,112,960 | `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e` |

## FlashBack 文件名

在独立目录放置 ZIP 中的原厂 CAP 副本与 `BIOSRenamer.exe`。运行原厂程序后退出码为 0，文件名从 `Pro-WS-W890-SAGE-ASUS-0603.CAP` 变为 `A5710.CAP`。重读改名后的文件，大小与 SHA-256 都与上表原厂 CAP 相同。这个文件名也见于本板 0603 的下载说明。华硕 FlashBack FAQ 要求核对相应型号的 BIOS、文件名和存储介质格式。A5710 板载控制器对内容错误的具体处理方式尚待实板确认。[本板下载说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [华硕 FlashBack FAQ](https://www.asus.com/support/faq/1038568/)

## 独立验签

直接解析原厂 CAP 的 4,096 字节文件头。按原顺序对 32 个 ROM 区域中标记 `0x200` 的 14 个区域进行 SHA-256 运算，覆盖 26,075,087 字节，再纳入 792 字节的区域描述表（含结束项）。从同一文件的两条 RSA 记录提取公钥，分别验证固件负载和发布密钥的签名。签发公钥与固件中对应 FFS 的公钥相符。验证使用 OpenSSL 4.0.2 的 `pkeyutl -verify`，参数为 RSA-2048-PSS、SHA-256、MGF1-SHA-256、8 字节盐值。

原厂 CAP 的 `$FID` 识别为 A5710，版本字段为 0603。签名区域与描述表摘要为 `8673e7c1bce69df01a0587e9cd484c0842c0f11476c270aa28a0773ef54f5c94`。发布密钥和固件负载的两项验证均通过。硬件 FlashBack 受理、写入和读板结果须由实板验收。

## 本轮子页审查整包

对最终文件 [A5710-0603-SUBPAGE-OFFLINE-REVIEW.CAP](A5710-0603-SUBPAGE-OFFLINE-REVIEW.CAP) 重复以上检查。实测大小为 **67,112,960 字节**，整包 SHA-256 是 `7fb47a0896fa26aa8d013ddf81cd369573f328fa825924e991c96b4436b1f24c`。包内 `$FID` 仍为 A5710/0603。4,096 字节文件头与原厂逐字节一致，SHA-256 为 `f6e510563a01f2ebdff16abf46856c400bc7534d468bfc9cbc86d15de6434cd7`。

OpenSSL 验证发布密钥上的签名通过。重新计算的签名区域与描述表摘要为 `e45e150b70d777944e3bb702b361b6cfe1afdda9d6b0667bd7ba45f9349156ae`，**修改后固件负载的原厂签名验证失败**。此文件用于离线审查。板载 FlashBack 控制器的受理情况未经实测。
