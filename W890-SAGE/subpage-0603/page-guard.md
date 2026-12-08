# A5710 0603 原生 Ai Tweaker 换页鉴权

**原厂回放结果。** 从根页 `0x2710` 选择题 `0x0003` 后，AMITSE 允许进入 Ai Tweaker `0x2713`。按 Esc 返回时，浏览器再次执行同一换页检查。两个方向都只运行一个原厂处理函数，返回 `EFI_SUCCESS`。该函数没有读取凭据。独立 Security 子页能处理自己的选题，跨页访问控制还需要接入浏览器。

## 原厂组件与执行边界

| 项目 | 本板实际值 |
| --- | --- |
| 原厂输入 | ASUS Pro WS W890-SAGE，A5710，0603 |
| 原厂 CAP SHA-256 | `405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e` |
| AMITSE PE SHA-256 | `ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7` |
| 源和目标表单集 | Setup 发布的 `7b59104a-c00d-4158-87ff-f04d6396a915` |
| Enter | 页索引 1 → 6，表单 `0x2710` → `0x2713`，分派 1 次，结果 `EFI_SUCCESS` |
| Esc | 页索引 6 → 1，表单 `0x2713` → `0x2710`，分派 1 次，结果 `EFI_SUCCESS` |

回放从原厂 ZIP 提取 AMITSE、Setup 和页面目录。沿用 `replay_subpage.Navigation` 的 EFI 服务和已发布 HII 的内存布局，执行原厂页、框架、控件、目标选择、页历史及回退代码。宿主提供按键并观察指令，没有登记换页处理函数、指定回调状态或改写 AMITSE。以上为组件执行结果，完整 BIOS 登录、真实固件变量和实板断电由实板覆盖。

已有 `oem-integration/check_factory_session.py` 的页签回放执行原厂菜单选择函数并观察其写入同一个目标页索引。它从准备好的页签记录开始，到索引写入为止。上表的两个完整原厂换页返回来自普通 Enter 和 Esc。

AMITSE 页处理函数 RVA `0x23f08` 先保存原页索引。只要本次操作改变索引，`0x240a1` 就以源表单集、源表单号、目标表单集、目标表单号调用 `0x10b40`。它查找选择器 `0xffff0029`，执行该组所有处理函数，返回最后一次调用的状态。浏览器在 `0x240b0` 比较 `EFI_ACCESS_DENIED`（`0x800000000000000f`）。匹配时恢复原页并结束处理，放行后才进入页历史和表单打开通知。原厂镜像的拒绝分支已核对指令，回放实际执行的是放行分支。

该 PE 内建表位于 RVA `0xabda0`。索引 182 是选择器，183 是分派器，184 是唯一处理函数 `0x1de60`，185 已是下一个选择器。处理函数只返回零。所查接口中没有向此表新增回调的运行时声明。本板已有 `source-search/search.json` 也没有匹配的 AMITSE 平台构建目标。表的 PE 段属性不能证明或替代受支持的登记接口。

## 可以交给固件维护方的最小材料请求

请提供适用于 **A5710 0603 上述 AMITSE PE** 的页切换前回调构建描述或受支持的扩展接口，带函数原型、链接目标及处理顺序。接口应把源和目标表单集、表单号交给策略，允许在目标内容出现前向浏览器返回 `EFI_ACCESS_DENIED`，并让拒绝状态成为该次最终返回值。收到后，可先以空变量进入 `0x2713`，再用专属测试变量从普通入口和左右页签分别触发拒绝，核对原页保持且没有目标页打开通知。随后接入凭据验证和离页重锁。

标准 `EFI_FORM_BROWSER2_PROTOCOL` 提供 `SendForm` 和 `BrowserCallback`。标准 `EFI_HII_CONFIG_ACCESS_PROTOCOL.Callback` 可以接收所属驱动的题目事件。两份声明均未提供向另一表单集订阅上述换页前授权的函数。子页的改密回调即使收到 Enter，也不能据此判定原生 Ai Tweaker 的入口已受保护。[EDK II FormBrowser2 声明](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/FormBrowser2.h) · [EDK II HiiConfigAccess 声明](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/HiiConfigAccess.h)

## 复核普通入口和 Esc

在本板工作目录使用项目回放环境（含 Unicorn、pefile、Capstone）执行。结果为两组 `[处理函数 RVA, 原厂返回值]`。

```python
from pathlib import Path
import hashlib, sys
for folder in ("native", "oem-integration", "subpage-0603"):
    sys.path.insert(0, str(Path.cwd() / folder))
from replay_subpage import AMITSE, DEFAULT_INPUT, Navigation, artifacts
from unicorn import UC_HOOK_CODE

setup, spf, browser = artifacts(DEFAULT_INPUT)
assert hashlib.sha256(browser).hexdigest() == "ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7"
m = Navigation(setup, browser, spf)
m.load_pages()
reads = []
def observe(_uc, addr, _sz, _ctx):
    if addr == AMITSE + 0x10b9f:
        reads.append([hex(m.get(m.reg("RAX") + m.reg("RDI") * 8) - AMITSE)])
    else:
        reads[-1].append(hex(m.reg("RAX")))
for rva in (0x10b9f, 0x240a6):
    m.uc.hook_add(UC_HOOK_CODE, observe, begin=AMITSE+rva, end=AMITSE+rva)
assert m.go(3)["selected"]["form"] == "0x2713"
assert m.key(0x17, 0) == 0 and m.selected()["form"] == "0x2710"
assert reads == [["0x1de60", "0x0"], ["0x1de60", "0x0"]]
print(reads)
```
