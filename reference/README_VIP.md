# VIP 解锁运行说明 — 飓风相机 2.0.9 (build 253)

## 交付物

| 文件 | 说明 | 状态 |
|---|---|---|
| 飓风相机-2.0.9_VIP解锁.ipa | LUT 数据补丁版 IPA（30 个 Premium 影调 pro=false） | executed（zip 完整性 + 条目回读已验证） |
| artifacts_lut/vip_unlock_v2.js | 全权益解锁 Frida 脚本 | executed（node --check 语法通过，A64 编码经 capstone 反汇编验证；真机效果 NOT RUN） |
| artifacts_lut/PATCH_TABLE.md | 二进制 patch 表（骨架→本轮已回填 3 处分支） | executed |
| artifacts_lut/ENTITLEMENT_AUDIT.md | 权益→门控→解锁机制审计 | executed |

## 使用（TrollStore 用户，推荐）

```bash
# 1. 安装 IPA（TrollStore 直接装，无需重签）
# 2. 注入脚本
frida -U -f com.ysjf.lutcamera -l artifacts_lut/vip_unlock_v2.js --no-pause
# 或对已运行进程
frida -U com.ysjf.lutcamera -l artifacts_lut/vip_unlock_v2.js
```

## 使用（非 TrollStore）

用 Sideloadly / 轻松签重签 IPA 后安装；TrollStore 之外的签名方式
会让 _CodeSignature 重新计算，与本补丁无冲突（补丁只改资源 json）。

## 脚本行为清单

- A 段 UserDefaults：boolForKey/objectForKey 对 vip|member|pro|iap|
  entitle|receipt|purchase|subscri 键强制真值；拦截 setObject 反改写；
  预置 iap.lastReceiptValidation / iap.pendingVerificationFailureAlert = YES。
- B 段分支（带版本校验，字节不符即跳过）：
  0x1002faff8 cmp w8,#1 → mov w8,#1（购买页「已开通专业版」）
  0x1002fb0fc cmp w0,#1 → mov w0,#1（购买页登录态）
  0x10019fc68 cmp w8,#1 → mov w8,#1（专业模式 switch）
- C 段实例：扫描 Purchase|IAP|Member|Entitle 类实例，写死 +0x10 = 1；
  回前台自动补扫。

## 已知边界（诚实声明）

1. **真机验证 NOT RUN**：脚本逻辑与静态依据均已核对，但没有 iOS 设备
   实测。首跑如有异常，日志会标注是 A/B/C 哪一段，发回即可修。
2. **权益 9（账号/云同步/优惠券）本地不可解锁**：服务端 base.ysjf.com/trade
   权威校验 AuthMembership.permanent/expireTime。
3. **版本锁定**：脚本硬编码 build 253 的地址；IPA 升级后需重新定位
   （重跑本会话的 xref 流程即可）。
4. LUT 数据补丁在 IPA 内，脚本与之独立——只装 IPA 不挂脚本也能用全部影调；
   挂脚本才解锁 Log 实况/导出/专业模式等 isVip 权益。

## 回滚

- IPA：还原 lutInfo.json 原始字节（artifacts_lut/ROLLBACK_lut.sh）
- 脚本：不注入即无任何修改；B 段补丁只存在于进程内存，重启即消