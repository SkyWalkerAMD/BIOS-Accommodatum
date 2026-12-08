# Ai Tweaker 独立密码工程审查

2026-12-08。审查对象包括三条 SAGE 开发线，以及同仓库中作为交付对照的 W790-ACE 和 Z790 HERO。本次对现有 7 个公开 ZIP 逐包核对 SHA-256，115 个归档成员全部通过 CRC。

## 三条 SAGE 开发线

| 板型与基线 | 本次实测 | 已有记录与待验收项 |
|---|---|---|
| Pro WS W890E-SAGE SE，0603 | 修正 UI08 和 Observer08 工作副本的 24 处旧目录引用，使用 Zig 0.14.1 编译 5 个 x64 COFF 对象。密码核心 6 组共 1,844 项断言通过，使用内存模拟存储。 | 历史 Runtime02 有 3 次 OVMF 冷启动、94 项检查。Management04 有 114 项 HII/UI 检查。原生菜单回调、退出重入鉴权和完整 CAP 集成仍待验证。 |
| Pro WS W890-SAGE，0603 | 独立验证本板原厂 ZIP 与 CAP。直接从 CAP 核对 Security `0x271D`、Ai Tweaker `0x2713` 的表单和跳转，校验器拒绝同版本的 W890E-SAGE SE CAP。 | 原厂 Security 页已有平台 Administrator 和 User 密码。本工程的 Ai Tweaker 凭据管理和与本板菜单的集成待实现。 |
| Pro WS W790E-SAGE SE，1904 / NATIVE12 | 核对原厂与审查镜像、比对申报变更区域，从实际镜像回读 38,912 字节的密码 Provider。NATIVE13 三个测试件与交付清单一致。另行核验 2003 原厂包。 | NATIVE12 历史运行共用同一份 OVMF 变量存储，两次独立进程分别通过 82 和 87 项检查，覆盖改密后跨重启旧密码拒绝和新密码生效。本次复核了记录。授权清除后的第三次独立冷启动、ASUS 原生 Setup 和真实主板仍待验证。 |

两个 W890 项目有各自的原厂镜像。W790E 的 1904 是现有修改版的工程基线，2003 是独立的原厂移植基线。[W890E-SAGE SE 官方产品说明](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890e-sage-se/) · [W890-SAGE 官方 BIOS](https://www.asus.com/motherboards-components/motherboards/workstation/pro-ws-w890-sage/helpdesk_bios?model2Name=Pro-WS-W890-SAGE) · [W790E-SAGE SE 官方 BIOS](https://www.asus.com/supportonly/pro%20ws%20w790e-sage%20se/helpdesk_bios/)

### 完整镜像的 SHA-256

| 板型 | 镜像 | CAP 或审查镜像的 SHA-256 |
|---|---|---|
| W890E-SAGE SE | 原厂 0603 | `c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1` |
| W890-SAGE | 原厂 0603 | `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e` |
| W790E-SAGE SE | 原厂 1904 | `aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3` |
| W790E-SAGE SE | NATIVE12 内部未签名审查镜像 | `b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02` |
| W790E-SAGE SE | 原厂 2003 | `a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4` |

## 同仓库的其他交付件

- **W790-ACE 1904 C06-R1** 的 CAP 摘要为 `be12cd8cf3513e75e8b02cef161b0bf101e27b0edcb5a7dd43197812c92e8ddf`。已有 9 次虚拟机冷启动记录，实机原生改密流程和 FlashBack 接受待验。
- **Z790 HERO 3107 S25** 的 CAP 摘要为 `c68036fe93fdbc45878adda70a1f10fe21d7d51056de87a44f3ba014215ab041`。后续实机记录验证了自动 LAN 通道选择和静态 IPv4 地址写入。
- **Z790 HERO 3107 S25 Inventory R8 公开测试版** 的 CAP 摘要为 `4f7b58dacb0715211b0afeae1aa7a4746bbd5ecbff656c91906058cb321e0c62`。已有 6 项网卡选择检查和 24 项同一驱动的离线模拟，真实设备须在本地完成配对和验收。

对上述三份修改 CAP 重新核查了签名，证书签名可验证，修改载荷未通过厂商签名核验。ACE 与 HERO 的两份原厂对照镜像均通过相同的两项检查。本次审查未执行实机刷写。
