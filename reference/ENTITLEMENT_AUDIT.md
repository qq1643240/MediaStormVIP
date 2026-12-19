# 会员权益门控审计 — 飓风相机 2.0.9 (com.ysjf.lutcamera)

## 审计结论（截至本轮）

会员状态是**单一布尔源**：`PurchasedManager.isVip`（`@Published`，实例偏移
0x10，元数据 0x100b9e240），辅以 `AuthMembership`（服务端，`permanent` /
`expireTime`）与 UserDefaults 缓存键 `iap.lastReceiptValidation`。
所有权益门控都读这同一个状态，没有按权益分权限的二级系统。

## 权益 → 门控映射（Observed，来自二进制字符串/代码 xref）

| # | 权益 | 门控提示字符串 | 字符串 VA | 门控读取点 | 解锁机制 |
|---|---|---|---|---|---|
| 1 | 30 个 Premium LUT | `lutInfo.json` `"pro": true` | 数据文件 | `LookResources` 按字段过滤 | **已解锁**：pro 全改 false（IPA 已重打包） |
| 2 | Log 实况模式 + Log 实况照片导出 | 解锁Log实况模式和视频导出Log实况照片 | 0x10091e560 | 0x1002fbd74 / 0x10038fadc | isVip getter |
| 3 | Pro 影调导出（选中影调仅限 Pro） | 当前选中的影调仅限Pro版导出 | 0x100916f10 | 0x10013908 / 0x1001a99d4 | isVip getter |
| 4 | 实况照片导出 | 实况照片仅限Pro版导出 | 0x10091f860 | 0x1003fe1f4 | isVip getter |
| 5 | Pro LUT 应用到拍摄 | 该影调为Pro版专属，已将拍摄原片保存至素材库内 | 0x100921f40 | 0x1004cb824 + 9 处 | isVip getter |
| 6 | 专业模式开关 | 未开启专业模式 / 开启专业模式 | 0x10091ac50/53 | 0x10019fc80（enum switch，cmp w8,#1） | 专业模式状态（独立于 isVip，见下） |
| 7 | 素材库解锁 | 解锁并打开素材库 | 本地化文件 | — | 未在二进制命中独立字符串（随 isVip） |
| 8 | 高亮影调（HDR） | 高亮影调仅支持烧录 等 | 0x10091d7e2 等 5 处 | — | isVip getter |
| 9 | 购买页 | 已开通专业版 / %@开通终身版 | 0x10091e4e0 / 0x10091e4c0 | 0x1002fb004 / 0x1002fb014 | isVip 分支（cmp w8,#1; b.ne） |
| 10 | 会员验证告警 | 会员验证失败 / iap.pendingVerificationFailureAlert | 0x10091bad0 | 0x10021b2d4 等 5 处 | UserDefaults 键 |

注：`_isVip` 选择器（0x100a266d0）只出现在**协议描述**中（无 IMP 实现），
不能从 ObjC 方法表直接 hook；getter 是 Swift 编译内联。

## 「我的订阅」显示需开通的原因

订阅页读取 `PurchasedManager.isVip`（false）+ `IAPManager` 的
`Transaction.currentEntitlements`（无购买记录）。我做的 LUT 数据补丁**不触碰**
这个状态——所以订阅页仍显示未开通，这是预期行为，不是补丁失效。

## 权益解锁状态总览

- **已解锁（数据层，已验证）**：全部 30 个 Premium LUT 的选用/预览。
  `pro:false` 后 LookKit 不再将其标记为会员专属。
- **待 unlock（需 isVip=true）**：
  - Log 实况拍摄/导出、实况照片导出、Pro 影调导出、Pro LUT 拍摄烧录、
    高亮影调、素材库（以上全部读 isVip）
  - 专业模式（独立的 `cmp w8,#1` enum 判断，位置 0x10019fc80）
- **不受本地补丁影响（服务端权威）**：账号系统 `AuthMembership`
  （`permanent`/`expireTime`，来自 `base.ysjf.com/trade`）、云同步、
  优惠券（stormcam.ysjf.com/#/coupon）。

## 下一步（补齐 isVip=true，二选一）

A. **运行时 hook（推荐，快）**：Frida/TrollStore 注入 vip_unlock.js，
   在真机定位 `PurchasedManager` 实例后把偏移 0x10 的 bool 写 1，
   并 hook `UserDefaults.boolForKey: iap.lastReceiptValidation` 返回 YES。
   同时把 0x10019fc80 的专业模式 switch（cmp w8,#1）置为恒真分支。
B. **静态二进制补丁**：patch 点已锁定为
   1) `0x1002faffc` `b.ne 0x1002fb020` → `b 0x1002fb020`（74→EA，无条件跳转，
      「已开通专业版」恒真）——仅影响购买页显示；
   2) 各权益门控的 isVip 读取结果判断——getter 内联分散，需真机 Frida
      trace 每个门控点的实际读取链后回填地址（静态未完成，NOT RUN）。

## NOT RUN 声明

- 权益 2/3/4/5/8 的 isVip getter 内联地址未回填：真机 Frida trace 是
  下一条可执行命令（`frida -U -l vip_unlock.js -f com.ysjf.lutcamera`）。
- 服务端校验行为未验证（无账号环境）。