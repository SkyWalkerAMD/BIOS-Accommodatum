# Z790 HERO 3107 S27 · Ubuntu 本机 IPMI

适用组合为 ROG MAXIMUS Z790 HERO、[3107 S27](../S27.md)、ASMB10-iKVM 1.3.13、Ubuntu 24.04 LTS amd64。实测内核为 `6.8.0-31-generic`。主板 DMI 的 3107 无法区分同版本的不同修改包，安装前请自行核对硬件和固件。这个配套工具不更新 BIOS 或 BMC，无需网络登录，不依赖 ipmitool。

## 已安装的机器

```sh
systemctl status z790-hero-ipmi.service --no-pager
sudo /usr/local/sbin/z790-hero-ipmi check
sudo /usr/local/sbin/z790-hero-ipmi sensors
```

服务为一次性任务，成功时显示 `active (exited)`。第二条命令通过 `/dev/ipmi0` 核对 Get Device ID 完整响应。第三条另外读取 SDR 和六项传感器，按 S27 已知记录核对编号、标签和换算参数。目录或记录不符会报错，读数不可用显示 NA。已安装 ipmitool 的主机还可用 `sudo ipmitool -I open mc info`。

## 首次安装

仅用于内核自动探测失败且缺少本地接口的上述组合。确认两个目标文件未被其他配置占用。在本目录核对 SHA256SUMS 后安装，任一步报错即停下排查。

```sh
sha256sum -c SHA256SUMS &&
sudo install -m 0755 z790-hero-ipmi /usr/local/sbin/z790-hero-ipmi &&
sudo install -m 0644 z790-hero-ipmi.service /etc/systemd/system/z790-hero-ipmi.service &&
sudo systemctl daemon-reload &&
sudo systemctl start z790-hero-ipmi.service &&
sudo /usr/local/sbin/z790-hero-ipmi check &&
sudo systemctl enable z790-hero-ipmi.service
```

## 工作方式及限制

实机上 [Linux ipmi_si 的 PCI 探测](https://github.com/torvalds/linux/blob/v6.8/drivers/char/ipmi/ipmi_si_pci.c)选择了 BAR0，间距 1，内核报告 `Interface detection failed`。已验证的 ASMB10 KCS 数据和状态寄存器分别在 BAR1 + 0xe88 和 + 0xe8c，宽度 1 字节，间距 4。服务按当前 PCI 资源计算偏移，使用[内核的 hotmod 参数](https://docs.kernel.org/driver-api/ipmi.html#the-system-interface-driver)注册，无需固定物理地址或改 GRUB。内核首次探测的失败日志仍可能存在。

- 服务先核对主板及 BIOS 版本，按需加载 ipmi_si 和 ipmi_devintf。有 ipmi0 时仅核对设备，遇到其他 IPMI 接口会停止。新注册前检查唯一 KCS 功能、PCI 标识、修订号、驱动绑定和 BAR 布局。BMC 身份在注册后通过设备节点核对，失败时不会自动拆除接口。
- 保持系统原有的设备权限。驱动接管后请勿并行用裸 MMIO 工具访问 KCS。依赖该设备的 systemd 任务可设置 `Requires=z790-hero-ipmi.service` 及 `After=z790-hero-ipmi.service`。
- 启动失败时查看 `journalctl -b -u z790-hero-ipmi.service`。服务最多在 120 秒内启动四次。硬件、固件或内核变更后请重新验证，避免直接放宽检查。

## 验证记录

实机从无节点开始，经服务注册生成唯一的 `/dev/ipmi0`，重复启动复用同一接口。实测 Get Device ID 匹配、58 条 SDR，CPU、主板、CPU Package、CPU_FAN 和 CPU_OPT_FAN 有有效数据。MB_CHA_FAN1 为 NA，CPU_OPT 的物理接线未核实。服务已启用，跨重启保持及其他内核尚待验证。下一次正常重启后可重复上面的检查。另用模拟 PCI 资源验证 BAR1 重定位和 13 组无效布局拒绝。

## 撤销

仅移除按以上步骤安装的两个文件。停止服务会保留本次启动中已经注册的内核接口，以免影响正在使用它的程序。下次正常重启时不再自动补注册。

```sh
sudo systemctl disable --now z790-hero-ipmi.service &&
sudo rm -- /etc/systemd/system/z790-hero-ipmi.service /usr/local/sbin/z790-hero-ipmi &&
sudo systemctl daemon-reload
```
