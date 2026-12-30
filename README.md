# vivo X200 Ultra（PD2454 / V2454A）KSuRoot 4.1.2 适配研究

2026-12-30 对一台 vivo X200 Ultra（Android 16 / OriginOS 6，`PD2454C_A_16.1.17.2.W10`，
安全补丁 2026-04-01，内核 `6.6.89-android15-8-g1f71897ac249-abogki467805059-4k`）
做的现场核对与审计记录。内容全部基于本机只读采集 + 公开上游源码比对，没有刷写任何分区。

## 结论速览

| 项 | 结果 |
|---|---|
| KSuRoot App | 安装的是 **v4.1.2**（versionCode 412），`base.apk` sha256 与 GitHub release asset digest 一致 `1660e288…3d9d` |
| 提权链 | **CVE-2026-43499（GhostLock）**，载荷 `libcve43499root.so` + `libbs.so`，KernelSU 3.3.0 LKM 已加载 |
| boot_b | `ANDROID!` v4，kernel 36,657,664 B @0x1000（未压缩 ARM64），内核 6.6.89 `g1f71897ac249` |
| vendor_boot_b | `VNDRBOOT` v4，page 4096，vendor_ramdisk 18,522,898 B（LZ4-legacy 8 块）→ cpio 420 条目 |
| vr.ko | 唯一 `lib/modules/vr.ko`（230,336 B），vermagic `6.6.89-android15-8-g69b092caab63-dirty-4k`，srcversion `8D01CC038515DB5CE4FF935` |
| tag 偏移 | `mrs x8,sp_el0; ldrb w9,[x8,#6]; ldrb w9,[x8,#0x2c]` → **tagA=6（0x06），tagB=44（0x2c）** |
| 4.1.2 载荷 | 内置 X200U 三合一 / neon11 / libbs 均内置 `#6`，与本机一致，**无需改写** |

## 两个需要注意的发现（审计账本 V-01 / V-02）

**V-01 — 自动匹配会选错载荷。**
KSuRoot 4.1.2 的 `BundledPayloadCatalog.resolve()` 用设备身份串（`ro.product.model`
= `V2454DA`、`ro.vivo.market.name` = `vivo X200 Ultra` 等）分词匹配关键词。
`vivo x200` 这个词组同时是「vivo X200」条目的关键词，而真正的 X200U 三合一
`libksu_vivo_iqoo13neo11x200u_6689_a.so` 是 `model = null`（manual-only），
其 `displayName` 分词包含 `iqoo/neo11` 等词，匹配不上本机 haystack。
结果：自动匹配落到 `SameKernel` 层的 `libksu_vivo_x200_6689_b.so`
（commit `b57af212129c`，不是本机的 `1f71897ac249`）。

→ 建议在 App 里**手动选「iQOO 13 / iQOO Neo11 / vivo X200 Ultra」三合一载荷**，
或继续用已实测成功的 `libbs.so`（sha256 `8c3410cb…95d9`）。

**V-02 — 非活动 A 槽是另一套固件。**
`boot_a` 内核 `6.6.89-android15-8-g6bf8136549d7-abogki463261049-4k`（2025-11-24），
`vendor_boot_a` 的 vr.ko vermagic `6.6.89-android15-8-g8520e999d38a-dirty-4k`。
catalog 里没有 6bf813 对应条目。OTA 成功切槽后会变成“无现成载荷”的状态。
更新系统前先备份 `/data/local/tmp/{libbs.so,libcve43499root.so,do-root.sh}`。

## 最新进展：已升 OriginOS 7，改用 CVE-2026-99490 一键恢复（2026-12-31）

本机随后升级到 **OriginOS 7**：

- `17.2.13.3.W10` → 内核 `6.6.127-android15-8-gd489d4ad2a70`（旧 43499 失效，用 **CVE-2026-98260** 成功提过 root）
- `17.2.13.4.W10`（当前）→ 内核 `6.6.127-android15-8-g74f250df7ca1`（内核 commit 变了，98260 也不能用，改用 **CVE-2026-99490**）

当前 17.2.13.4 上已实现 **AxKit 插件一键恢复 Root**（替换插件 `common/ksu.sh` 为 99490 链，其他功能文件零改动）：

- 真机重启后一键实测通过：`run_chain.sh` 本体 **约 2 秒**完成，`su` → `uid=0(root) context=u:r:ksu:s0`，
  `kernelsu ... Live` 正常加载，SELinux Enforcing，`post-fs-data` / `services` 补启动阶段 `rc=0`。
- KernelSU 管理器建议用 **官方 v3.3.1**（uapi 5，与 99490 的 `bind_table.txt` 匹配）。

详细过程、使用条件与脚本：
→ [docs/ORIGIN7-99490.md](docs/ORIGIN7-99490.md) · 插件脚本 [docs/axkit-tools/ksu.sh](docs/axkit-tools/ksu.sh)

配套 KernelSU / AxManager 分支与构建包：
- 官方 KernelSU v3.3.1 管理器配合 99490 链（fork 代码见 `Siu-Leung/AxManager` 的 `android17-compat-review` 分支，
  用于修复 AxManager v3.0.0 在 Android 17 上的服务回连与包列表问题）。

## 仓库结构

```
.
├── README.md                 ← 本文件
├── docs/
│   ├── AUDIT-LEDGER.md       ← 43499 阶段审计账本（18 Facts / 5 Closed / 2 Findings）
│   ├── ORIGIN7-99490.md      ← OriginOS 7 / CVE-2026-99490 与 AxKit 一键 Root 文档
│   └── axkit-tools/
│       ├── ksu.sh            ← AxKit 插件新版 Root 恢复脚本（调用 99490，接口不变）
│       └── MANIFEST.sha256   ← 12 个 99490 资产的 sha256 清单
└── tools/
    ├── vendor_boot_study.py  ← vendor_boot.img → LZ4-legacy → cpio → vr.ko → tag 偏移
    ├── vrko_tag_scan.py      ← 独立 vr.ko 扫描（vermagic/srcversion/tagA/tagB）
    └── build_axkit_kit.py    ← 从官方 VivoRoot v3.12.0 APK 提取并校验生成 p99490 资产
```

## 工具用法

```bash
# 从 vendor_boot.img 一路解到 vr.ko 并读出 tagA/tagB
python3 tools/vendor_boot_study.py vendor_boot_b.img --save-vrko vr.ko

# 单独扫一份 vr.ko（可选反汇编）
python3 tools/vrko_tag_scan.py vr.ko --disasm
```

实测输出（本机）：

```
VNDRBOOT v4 page_size=4096 ramdisk_size=18522898 header_size=2128
ramdisk @0x1000 len=18522898 head=02214c18b6502500e030373037303130
cpio entries=420 decoded=62884096 bytes
FOUND lib/modules/vr.ko size=230336
  vermagic  = 6.6.89-android15-8-g69b092caab63-dirty-4k SMP preempt mod_unload modversions aarch64
  srcversion= 8D01CC038515DB5CE4FF935
  depends   = vklp
  tagA=6 (0x06)  tagB=44 (0x2c)  mrs@0xc50
```

依赖：Python 3.9+ 标准库；`--disasm` 需要 `capstone`（可选）。

## 与上游的关系

- 载荷与目录数据来自 [hmascs/KSuRoot](https://github.com/hmascs/KSuRoot) v4.1.2（Apache-2.0）；
  本仓库只做只读比对，不包含任何二进制载荷。
- `vr.ko` 的 tag 判据与 KSuRoot `VrKoProbe` / `VrKoTagPatcher` 的 lead 同源
  （`mrs xN, sp_el0` 后跟 `ldrb/strb` 立即数），本仓库的扫描条件是简化复刻。

## 更新系统时注意

CVE-2026-43499 上游修复于 6.6.140 / 6.1.175 / 6.12.86，Android 2026-11 安全公告收录。
本机 `6.6.89` + 补丁 `2026-04-01` 仍在窗口内；一旦 OTA 到 6.6.127（OriginOS 7 / 17.2.x），
43499 失效，需改看 CVE-2026-98260 / CVE-2026-99490 路线（VivoRoot 等社区工具）。
