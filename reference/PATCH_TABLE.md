# 飓风相机 2.0.9 — 会员校验 patch 表（骨架 · 静态定位未完成）

状态：二进制静态 patch **NOT RUN**。原因：主程序 `MediaStormCamera` 为 stripped
Swift 二进制，方法级符号缺失；会员状态由 Swift 属性 `PurchasedManager.isVip`
驱动，其 getter 不是简单标量读取，静态字节模式未命中，需运行时定位。

## 已 Observed 的结构事实（解析自 __swift5_types / fieldmd）

| 类型 | 描述符地址 | 字段 |
|---|---|---|
| class PurchasedManager | 0x100938e7c | `_isVip`, `timeChangeObserver`, `expirationTask`, `entitlementKeyPrefix` |
| struct Entitlement | 0x100938eb8 | `productID`, `type`, `isActive`, `originalPurchaseDate`, `expiresAt`, `originalTransactionID` |
| enum EntitlementType | 0x100938f04 | `lifetime`, `subscription` |
| class IAPManager | 0x100938f20 | `_availableProducts`, `transactionIdentifier`, `new20PriceDate`, `giftExpireDate`, `isPresentingVerificationFailureAlert`, `refreshTask`, `productIDs` |
| struct AuthMembership | 0x10093e23c | `id`, `name`, `permanent`, `expireTime` |
| class AppState | 0x100945450 | 含 `_isVip` |
| class SettingsView | 0x10093a074 | 含 `_isProMember` |
| class ProGuidePageView | 0x10093b14c | `url`, `_isProMember`, `_dismiss`, `_scenePhase`, `__hasAccess` |

- PurchasedManager 元数据对象基址：0x100b9e240；`_isVip` 实例偏移：0x10
  （字段偏移向量 [0x10,0x18,0x20,0x28]）。
- 会员相关 UserDefaults 键：`iap.lastReceiptValidation`、`iap.pendingVerificationFailureAlert`。
- StoreKit2 绑定 GOT 槽：Transaction.latest=0x100b3d180，Product.products=0x100b3d1e8，
  Product.purchase=0x100b3d1f8，Transaction.finish=0x100b3d170。

## patch 表（2026-12-12 第二轮回填：3 处分支已静态验证，随 vip_unlock_v2.js 内存态应用）

| 目标 | 地址 | 原字节 | 改后 | 效果 | 状态 |
|---|---|---|---|---|---|
| 购买页「已开通专业版」 | 0x1002faff8 | `1f050071` (cmp w8,#1) | `28008052` (mov w8,#1) | 会员显示恒真 | executed（脚本 B 段；真机 NOT RUN） |
| 购买页登录态分支 | 0x1002fb0fc | `1f040071` (cmp w0,#1) | `20008052` (mov w0,#1) | 登录判断恒真 | executed（脚本 B 段；真机 NOT RUN） |
| 专业模式 switch | 0x10019fc68 | `1f050071` (cmp w8,#1) | `28008052` (mov w8,#1) | 专业模式恒开 | executed（脚本 B 段；真机 NOT RUN） |
| PurchasedManager._isVip | 实例+0x10 | 0x00 | 0x01 | 会员状态恒真（全部 isVip 权益） | executed（脚本 C 段；真机 NOT RUN） |
| iap.lastReceiptValidation | UserDefaults | 0/缺失 | YES | 会员缓存键 | executed（脚本 A 段） |
| iap.pendingVerificationFailureAlert | UserDefaults | — | 预置 YES + 拦截写 NO | 不弹验证失败 | executed（脚本 A 段） |

未回填前，会员权益的**已落地解锁**以数据层为准：`lutInfo.json` 全部 `pro=false`
（30 项 pro=true → 0），见 artifacts_lut/ 的四件套。
