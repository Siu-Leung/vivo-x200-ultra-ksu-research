# Audit State Ledger

> 长任务只维护这一份账本，禁止另写流水账。每推进一个阶段更新一次。

**任务**：vivo X200 Ultra KSuRoot v4.1.2 更新 + boot/vendor_boot 研究（重新审计）
**开始时间**：2026-12-30 21:21
**最后更新**：2026-12-30 21:50

---

## 0. Scope & Calibration

| 项 | 内容 |
|---|---|
| **In-Scope** | 本机活动槽镜像解析、vr.ko 标记偏移、载荷适配、4.1.2 安装与载荷匹配逻辑复核 |
| **Out-of-Scope** | 不刷写分区、不改系统、不解除 OTA 拦截 |
| **Environment Baseline** | Phase 0 三对照见下 |

### Phase 0 环境基线

```
positive: getprop ro.build.version.release → 16（有效）；su -c id → uid=0 context=u:r:ksu:s0     [PASS]
negative: getprop ro.build.version.nonexistent_xyz → 空串（与正样本可区分）                       [PASS]
sentinel: ls /data/local/definitely_missing_file → No such file，exit 1（明确失败非假成功）        [PASS]
verdict: TRUSTED
```

---

## 1. Architecture Snapshot

**Layers**（KSuRoot 提权 → KernelSU）：

```
KSuRoot App (com.ting.root 4.1.2)
  ↓ 选载荷（自动匹配 / 手动三合一 / libbs.so）
libcve43499root.so（CVE-2026-43499 GhostLock 提权助手，uid 2000→0）
  ↓ --run-payload
libbs.so / libksu_*.so（LD_PRELOAD 载荷，含 vr.ko 抹标记 + pselect 链）
  ↓ 得到 su 守护
libksud.so late-load --kmi android15-6.6 --allow-shell
  ↓
KernelSU LKM（/proc/modules: kernelsu）→ /system/bin/su（ksu 域）
```

**Key Controls Observed**：

| 控制 | 位置 | 证据 |
|---|---|---|
| vivo vr.ko 反 root 绕过（tagA=6 / tagB=44） | 载荷内 patch_task_vr_tag | F-10, F-11, F-14 |
| OTA 拦截（no_ota 模块 + 20-ota-guard.sh） | /data/adb/service.d | F-16 |
| KernelSU late-load | ksud 3.3.0 | F-02 |

---

## 2. Verified Facts

| ID | 事实描述 | 证据 / 对照结果 |
|---|---|---|
| F-01 | 设备 = vivo X200 Ultra（PD2454/V2454DA），Android 16，`PD2454C_A_16.1.17.2.W10`，补丁 `2026-04-01`，内核 `6.6.89-android15-8-g1f71897ac249-abogki467805059-4k`，活动槽 `_b` | getprop ro.boot.slot_suffix=_b；uname -r；ro.vivo.market.name=vivo X200 Ultra |
| F-02 | 当前 root 活着：`su` → uid=0 context=u:r:ksu:s0；`kernelsu` 模块 Live；ksud 3.3.0；KernelSU 管理器 v3.3.0 | /proc/modules；`/data/adb/ksud -V`；dumpsys package me.weishu.kernelsu |
| F-03 | KSuRoot App 已装 4.1.2（versionCode 412，targetSdk 36）；安装 base.apk sha256 `1660e288…3d9d` = GitHub release asset 官方 digest；release tag v4.1.2 发布于 2026-10-02 | dumpsys package com.ting.root；GitHub API releases/latest digest；sha256sum |
| F-04 | App 安装时间戳 firstInstallTime=lastUpdateTime=2026-12-30 21:26:27，数据目录同刻新建 | dumpsys package；ls -ld /data/data/com.ting.root |
| F-05 | `/data/local/tmp/libcve43499root.so` sha256 `c6b0612b…9eec` 与 4.1.2 / 4.1.0 内置版完全一致 | sha256sum 双侧比对 |
| F-06 | `/data/local/tmp/libbs.so` sha256 `8c3410cb…95d9` 与 4.1.2 / 4.1.0 内置 libbs.so 一致；含 "vr detag" 代码 | sha256sum；strings |
| F-07 | boot_b：ANDROID! v4，kernel_size=36,657,664 @0x1000，未压缩 ARM64 Image（MZ）；Linux version `6.6.89-android15-8-g1f71897ac249-abogki467805059-4k`，#1 SMP PREEMPT Thu Dec 11 01:56 UTC 2025 | dd 读 boot_b、偏移解析、strings |
| F-08 | boot_a 内核不同：`6.6.89-android15-8-g6bf8136549d7-abogki463261049-4k`（Nov 24 2025） | dd 读 boot_a strings |
| F-09 | vendor_boot_b：VNDRBOOT v4，page 4096，vendor_ramdisk_size=18,522,898 @0x1000；LZ4-legacy 8 块 → cpio 62,884,096 B / 420 条目 | 头解析 + LZ4 解码 + cpio 遍历 |
| F-10 | vendor_boot_b 内只有 1 份 `lib/modules/vr.ko`（230,336 B），vermagic `6.6.89-android15-8-g69b092caab63-dirty-4k`，srcversion `8D01CC038515DB5CE4FF935` = 设备 /sys/module/vr/srcversion | cpio 条目遍历；cat /sys/module/vr/srcversion |
| F-11 | vr.ko .text@0xc50 反汇编：`mrs x8,sp_el0; ldrb w9,[x8,#6]; ldrb w9,[x8,#0x2c]` → tagA=6 (0x06)、tagB=44 (0x2c) | capstone 反汇编，与 KSuRoot README「6.6=0x06」一致 |
| F-12 | 4.1.2 内置 X200U 三合一载荷 `libksu_vivo_iqoo13neo11x200u_6689_a.so`（sha 9033f24d…，157,784 B），kernelCommits={1f71897ac249}，但 model=null（manual-only） | BundledPayloadCatalog.kt L323-336；sha256sum |
| F-13 | 按设备真实身份串推演 resolve()：`vivo x200` 关键词命中 vivo X200 条目（commits 177325e1c8c7 / b57af212129c），commit 不匹配 → 落到 SameKernel 首项 `libksu_vivo_x200_6689_b.so`（b57af212129c）；三合一 displayName 含 iqoo/neo11 分词不全，不进入候选 | matchesModel 分词模拟 + ALL 顺序（b 在 a 前） |
| F-14 | 4.1.2 的 libbs.so / neon11 / 三合一三份载荷均内置 tagA=6（锚点 add x1,x23,#0x2c 附近 5 处），与本机 tagA 一致，无需改写 | capstone 锚点扫描 |
| F-15 | vendor_boot_a 的 vr.ko vermagic = `6.6.89-android15-8-g8520e999d38a-dirty-4k`，与 B 槽不同 | dd 读 vendor_boot_a strings |
| F-16 | OTA 拦截仍在生效：no_ota 日志 state=BLOCKED，update_engine=stopped，bbk_update_notice=-1 | cat no_ota.log；settings get |
| F-17 | 残留临时文件：设备 /data/local/tmp/ksu_boot_study 192 MB + APK 62 MB；沙箱 workspace 163 MB | du -sh |
| F-18 | 审计前（21:13）`pm list packages \| grep -iE 'ksu\|root'` 只有 `me.weishu.kernelsu`，`pm path com.ting.root` 为空 → 当时 KSuRoot App 并未安装（只有 /data/local/tmp 的载荷文件） | 21:13 工具输出原文 |

---

## 3. Closed Branches

| 分支 | 状态 | 否决 / 止损依据 |
|---|---|---|
| shell base64 管道推 62 MB APK 到设备 | `CLOSED_DISPROVED` | 命令过长，文件未创建（ls 报 No such file）；改设备 curl 直下成功，sha 一致 |
| vendor_boot_b 内存在两份 vr.ko（平铺+版本目录） | `CLOSED_DISPROVED` | cpio 420 条目里 vr.ko 只有 1 条 `lib/modules/vr.ko` |
| 4.1.2 需手工改写 tagA（0x04/0x06 不确定） | `CLOSED_DISPROVED` | 反汇编+机器码扫描：三份载荷都内置 #6，本机 vr.ko tagA=6 一致（F-11/F-14） |
| libcve43499root.so 4.1.0→4.1.2 变更导致旧载荷不兼容 | `CLOSED_DISPROVED` | 两份 sha256 完全相同 c6b0612b…（F-05，4.1.0 APK 单独解包对照） |
| 存在比 v4.1.2 更新的 KSuRoot 发布 | `CLOSED_DISPROVED` | GitHub releases/latest = v4.1.2（2026-10-02），无更新 |

---

## 4. Active Hypotheses

| ID | 假设（可证伪） | 对照实验（单变量） | 判定标准 | 预算 |
|---|---|---|---|---|
| H-01 | 4.1.2 的完整提权链在本机（重启后）可复现成功 | 重启→干净态跑 4.1.2 流程 vs 现状（01:07 旧包跑成功） | 成功=uid0+ksu 模块回来；失败=日志报错 | 1 次（需用户同意重启） |
| H-02 | App 自动匹配会给 X200U 推荐错误载荷（vivo X200 b57af） | 源码推演（已做）vs 真机 App 界面点击 | 真机若显示 "vivo X200 / 可能可用" 则成立 | 1 次 |
| H-03 | 系统 OTA 更新后现有载荷将失效 | 更新后 uname -r 对比 1f71897ac249 | 新 commit 不同即成立 | 待用户执行 OTA |

---

## 5. Findings

| ID | 级别 | 根因标题 | 关联 Facts | 反证结论 | 修复建议 |
|---|---|---|---|---|---|
| V-01 | Medium | 4.1.2 自动匹配会把 X200 Ultra 指向 vivo X200 的 b57af 载荷，真正的 X200U 三合一载荷是 manual-only 不会自动选中 | F-12, F-13, F-01 | CONFIRMED | App 里手动选「iQOO 13 / iQOO Neo11 / vivo X200 Ultra」三合一，或直接用已成功的 /data/local/tmp/libbs.so；别点自动推荐的 vivo X200 |
| V-02 | Medium | 非活动 A 槽是另一套内核（6bf8136549d7 / vr 8520e999d38a），切槽或 OTA 后 4.1.2 无任何现成匹配载荷 | F-08, F-15, F-07 | CONFIRMED | 未更新前不要切槽；更新后按新 uname -r 重新匹配/构建载荷（4.1.2 支持 vendor_boot 读偏移） |

### 反证五问记录

**V-01** 判定：`CONFIRMED`

1. 最简单的良性解释：App 可能只是把三合一当“可选手动项”，用户自己会挑 → 排除：SameKernel 层直接按 `candidates.firstOrNull` 自动给出 x200_6689_b（b57af），并不标“未匹配 commit”；三合一 model=null 连候选都进不去（F-13）。
2. 逻辑一致性：按设备真实 getprop 身份串 + catalog 源码逐行推演，`matchesModel(["vivo x200"])` 为 true；三合一 displayName 分词缺 iqoo/neo11 为 false；ALL 顺序 b 在 a 前 → 推出 b57af。不是倒置推理。
3. 对照与环境有效性：配对对照 = 同一 haystack 下“vivo x200”组 true vs 三合一 displayName 组 false，可区分；未依赖任何网络/缓存。
4. 是否与其他结论同根因：单一根因，未重复计数。
5. 严重性匹配：有已成功替代路径（libbs.so 实测成功），误选最坏是提权失败或负载不稳，不损数据 → Medium。

**V-02** 判定：`CONFIRMED`

1. 最简单的良性解释：A 槽也许只是旧固件，用户不切槽就没事 → 排除：OTA 正常就会切槽，属更新系统时真实会撞到的路径。
2. 逻辑一致性：boot_a / vendor_boot_a 的 commit 与 veragic 实测均不同于 B（F-08/F-15），catalog 无任何 6bf8136549d7 条目 → 推得“无现成载荷”。
3. 对照与环境有效性：同机两槽直接对读，变量唯一（槽位），结果可区分。
4. 是否与其他结论同根因：与 V-01 根因不同（一个是 A 槽固件版本，一个是匹配表 model=null）。
5. 严重性匹配：影响更新后 root 可用性，需重新构建载荷；非即刻故障 → Medium。

---

## 6. Known Gaps

| 盲区 | 原因 | 若补做需要什么 |
|---|---|---|
| 未重启重跑 4.1.2 完整提权链 | 当前 root 是 01:07 旧包那次；重启会断当前 root，需用户同意 | 用户同意后走一次 do-root/ksu.sh 验证 |
| 未在 App UI 实际点过自动匹配 | 只做了源码+身份串推演 | 打开 App 看推荐条目是否 "vivo X200" |
| 4.0.0→4.1.2 升级时应用偏好是否保留 | firstInstallTime 显示 21:26:27（疑似重装态） | 查旧 App 备份或用户确认 |
| A 槽 6bf8136549d7 固件对应载荷未研究 | 超出本轮范围（活动槽是 B） | 需要 A 槽 vendor_boot_a 的 vr.ko 与内核偏移 |
| OTA 更新后的内核/补丁未核实 | 用户尚未执行更新 | 更新后读 uname -r + security_patch |

---

## 变更日志

| 时间 | 阶段 | 变更 |
|---|---|---|
| 21:21 | Phase 0 | 初始化账本目录，读设备基线 |
| 21:26 | Phase 1 | KSuRoot 4.1.2 装机（sha 对齐 release digest） |
| 21:30-21:35 | Phase 1 | boot_b/vendor_boot_b 抓取与解析；vr.ko 提取 tagA=6 |
| 21:36-21:44 | Phase 2 | 载荷匹配逻辑复核、tagA 机器码扫描、V-01/V-02 定案 |
| 21:50 | Phase 3 | 账本补齐，--final 校验 |
