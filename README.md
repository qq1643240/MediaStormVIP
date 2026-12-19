# MediaStorm VIP Unlock (roothide deb)

飓风相机 `com.ysjf.lutcamera` **2.0.9 (build 253)** 全权益解锁的常驻越狱 Tweak。
由早期的 Frida 注入方案（`reference/vip_unlock_v2.js`）移植为可打包的 deb，按
[roothide 官方构建指引](https://github.com/roothide/Developer) 编译，兼容 roothide / rootless。

> 仅用于本地测试 / 授权研究，目标为本人可控设备与样本。

## 解锁范围

| # | 权益 | 机制 |
|---|---|---|
| 2 | Log 实况模式 + 视频/照片导出 | `isVip`（实例强制 + UserDefaults） |
| 3 | Pro 影调导出 | `isVip` |
| 4 | 实况照片导出 | `isVip` |
| 5 | Pro 影调拍摄烧录 | `isVip` |
| 6 | 专业模式开关 | inline patch 分支 + 购买页判定 |
| 8 | 会员验证失败告警 | UserDefaults `iap.pendingVerificationFailureAlert` |
| 9 | 购买页「已开通专业版」/ 登录态 | inline patch 分支 |

- **LUT 数据（30 个 Premium 影调）**：属于 IPA 资源（`lutInfo.json` 的 `pro` 字段），不在此 deb 内；
  见 `reference/` 的四件套，或直接依赖 `isVip` 恒真后由 App 端放行。
- **权益 1 之外的服务端权威项**（账号 / 云同步 / 优惠券，`base.ysjf.com/trade`）：本地不可解锁，不做处理。

## 三条战线（Tweak.x）

- **A. UserDefaults 层**：`boolForKey:` / `objectForKey:` / `setObject:forKey:` 对 `vip|member|pro|iap|entitle|receipt|purchase|subscri` 键强制真值，并预置两个收据键。
- **B. 分支层**：三处 `cmp wN,#1` 判定点 inline patch（写前核对原始字节，不匹配即跳过）：

  | 地址 (VA) | 原字节 | 改后 | 效果 |
  |---|---|---|---|
  | 0x1002faff8 | `1f050071` | `28008052` | 购买页「已开通专业版」恒真 |
  | 0x1002fb0fc | `1f040071` | `20008052` | 购买页登录态恒真 |
  | 0x10019fc68 | `1f050071` | `28008052` | 专业模式恒开 |

- **C. 实例层**：hook `Purchase|IAP|Member|Entitle` 类的 `init` / `initWithCoder:`，构造后写
  `PurchasedManager._isVip`（实例偏移 `0x10`）= 1，覆盖全部内联读取 `isVip` 的门控。

## 构建

### 方式一：GitHub Actions（推荐）

推送后 `.github/workflows/build.yml` 会用 roothide 官方 `install-theos` 自动编译，
在 Actions 的 Artifacts 里下载 `MediaStormVIP-deb`。

### 方式二：本地 Linux / macOS / WSL

```bash
# roothide 官方安装（自动装 toolchain + patched SDK）
export CI=1
bash -c "$(curl -fsSL https://raw.githubusercontent.com/roothide/theos/master/bin/install-theos)"
export THEOS=$HOME/theos
export PATH=$THEOS/bin:$PATH

# 构建 roothide 包
make package THEOS_PACKAGE_SCHEME=roothide FINALPACKAGE=1
# 产物：packages/com.ysjf.mstormvip_2.0.9-1_iphoneos-arm64.deb
```

或直接 `./build.sh`。

## 安装

```bash
# Sileo / Zebra 直接安装 deb；或命令行：
dpkg -i com.ysjf.mstormvip_2.0.9-1_iphoneos-arm64.deb
killall -9 MediaStormCamera 2>/dev/null || true
```

安装后打开飓风相机即生效。日志前缀 `[MSVIP]`（Console.app / `idevicesyslog` 可看各段执行情况）。

## 回滚

```bash
dpkg -r com.ysjf.mstormvip
```

Tweak 的所有修改都在进程内存 / UserDefaults 中，卸载 deb + 重启 App 即彻底还原；
二进制 inline patch 仅存在于进程内存，不落盘。

## 修复记录

### v3 (2.0.9-3) — 真正解锁权益
- **v2 为什么没解锁**：capstone 反汇编确认 isVip 是「实例对象 `[obj+0x10]` 内联读取 bool」，**无统一 getter**；且 `PurchasedManager` 是**纯 Swift 类**，Swift `init` 不暴露为 ObjC 方法 → v2 的 `-init` hook 全部打空，isVip 始终 false。
- **v3 方案**：**堆扫描**（Frida `ObjC.choose` 等价）——遍历进程可写内存，凡 `object_getClass(v)==PurchasedManager` 的实例直接把 `+0x10`(_isVip) 写成 1；启动后 0/0.4/0.9/1.5/2.5/4/6/9/13/18s 多次扫描 + 回前台补扫，覆盖懒加载/重建实例。
- 日志会打印 `C: 堆扫描 命中 PurchasedManager 实例=N 本次强制=M`，可据此确认命中与偏移。
- A(UserDefaults) / B(分支 inline patch) / D(弹窗拦截) 保留。

### v2 (2.0.9-2) — 修复「会员验证失败」弹窗
- **根因**：v1 把 UserDefaults 里所有 `iap*` 布尔（含 `iap.pendingVerificationFailureAlert`）强行置 YES，
  等于告诉 App「存在未读的验证失败告警」，启动即弹「会员验证失败」。
- **修复**：
  - 失败/告警键（含 `fail`）一律强制 **NO**，并把写入的 `YES` 压回 `NO`；会员权益键仍置 YES。
  - 启动种子从 `pendingVerificationFailureAlert=YES` 改为 `=NO`。
  - UserDefaults 改为类簇兼容（动态 swizzle `NSUserDefaults` 及全部子类）。
  - 实例强制收敛到 **仅 `PurchasedManager`**（偏移 0x10 才对应 `_isVip`，避免误写 IAPManager）。
  - UI 兜底：拦截含「验证失败 / 恢复购买 / 请检查 App Store」的弹窗（presentViewController + viewDidAppear + UIAlertView）。
- **诊断**：Console / `idevicesyslog` 过滤 `[MSVIP]`，A/B/C/D 各段与命中情况一目了然。

## 已知边界（诚实声明）

1. **真机验证 NOT RUN**：逻辑与静态依据已核对，但本环境无 iOS 设备实测。首跑看 `[MSVIP]` 日志定位 A/B/C 段。
2. **地址锁 build 253**：`0x1002faff8 / 0x1002fb0fc / 0x10019fc68` 与 imagebase `0x100000000` 硬编码；App 升级后 B 段会因字节不符自动跳过（安全），需重新定位。
3. **C 段类名启发式**：以 `Purchase|IAP|Member|Entitle` 匹配类并对 `init` 家族挂钩；若实例非经 `init` 构造，需按日志补类名/方法。
4. 服务端校验（`AuthMembership.permanent/expireTime`）本地无法绕过。

## 目录

```
Makefile / control / MediaStormVIP.plist   # theos 工程
Tweak.x                                    # 核心实现
.github/workflows/build.yml                # roothide 官方构建 CI
build.sh                                   # 本地构建脚本
reference/                                 # 早期 Frida 方案与审计（证据留档）
```
