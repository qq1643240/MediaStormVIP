/**
 * vip_unlock.js (v2) — 飓风相机 (MediaStormCamera) 2.0.9 全权益解锁
 * com.ysjf.lutcamera  |  iOS / arm64  |  Frida 注入 (TrollStore / Sideloadly / 轻松签)
 *
 * 覆盖范围（对应 ENTITLEMENT_AUDIT.md）
 *   1. Premium LUT            → 数据层已解锁（lutInfo.json pro=false，随 IPA）
 *   2. Log 实况 / Log 实况照片 → isVip
 *   3. Pro 影调导出            → isVip
 *   4. 实况照片导出            → isVip
 *   5. Pro 影调拍摄烧录        → isVip
 *   6. 专业模式                → 独立 enum switch (0x10019fc6c)
 *   7. 高亮影调 HDR            → isVip
 *   8. 会员验证失败告警        → UserDefaults iap.pendingVerificationFailureAlert
 *   9. 账号/云同步/优惠券      → 服务端权威，本地不可解锁（不处理）
 *
 * 三条战线
 *   A. UserDefaults 层：vip/member/pro/iap/entitle/receipt 键强制真值
 *   B. 分支层：三处已静态验证的 cmp wN,#1 判定点改恒真
 *   C. 实例层：运行时定位 PurchasedManager，写死 _isVip(偏移 0x10)=1
 *
 * 静态依据（Observed，build 253 / 2.0.9）
 *   - PurchasedManager 元数据 0x100b9e240，字段偏移向量 [0x10,0x18,0x20,0x28]
 *   - 0x1002faff8  cmp w8,#1 (1f050071)  → 「已开通专业版」显示分支
 *   - 0x1002fb0fc  cmp w0,#1 (1f040071)  → 购买页登录态分支
 *   - 0x10019fc68  cmp w8,#1 (1f050071)  → 专业模式 enum switch
 *   - imagebase 0x100000000（脚本按 VA-0x100000000 换算文件内偏移）
 *
 * 版本防护：每条指令写入前核对原始字节，不匹配即跳过并告警，绝不误改。
 */

'use strict';

const MODULE = 'MediaStormCamera';
const IMAGEBASE = 0x100000000;
const DRY_RUN = false;   // true: 只打印不写入

const VIP_KEY_RE = /(vip|member|pro|iap|entitle|receipt|purchase|subscri)/i;

// 门控点：VA → {expect: cmp 原始字节, patch: 替换字节, note}
const SITES = [
    { va: 0x1002faff8, expect: '1f050071', patch: '28008052', note: '购买页-已开通专业版 (cmp w8,#1 -> mov w8,#1)' },
    { va: 0x1002fb0fc, expect: '1f040071', patch: '20008052', note: '购买页-登录态 (cmp w0,#1 -> mov w0,#1)' },
    { va: 0x10019fc68, expect: '1f050071', patch: '28008052', note: '专业模式-switch (cmp w8,#1 -> mov w8,#1)' },
];

// PurchasedManager._isVip 实例偏移（fieldOffsetVector [0x10,0x18,0x20,0x28] 第 0 项）
const ISVIP_OFFSET = 0x10;
// Swift 实例类名过滤：_TtC16MediaStormCamera16PurchasedManager 等
const INSTANCE_CLASS_RE = /Purchase|IAP|Member|Entitle/i;

function log(m) { console.log('[VIP] ' + m); }
function warn(m) { console.log('[VIP][warn] ' + m); }
function sprintf() {
    // 极简 %s 格式化，避免依赖 frida 的全局 printf
    let s = arguments[0];
    for (let i = 1; i < arguments.length; i++) s = s.replace('%s', String(arguments[i]));
    return s;
}
function buf2hex(buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}
function hex2buf(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) out[i / 2] = parseInt(hex.substr(i, 2), 16);
    return out.buffer;
}

// ---------------------------------------------------------------- A. UserDefaults

function hookUserDefaults() {
    const U = ObjC.classes.NSUserDefaults;
    if (!U) { warn('NSUserDefaults 不存在，跳过 A 段'); return; }

    Interceptor.attach(U['- boolForKey:'].implementation, {
        onEnter: function (args) {
            this.hit = false;
            try { this.hit = VIP_KEY_RE.test(args[1].toString()); } catch (e) {}
        },
        onLeave: function (retval) {
            if (this.hit && retval.toInt32() === 0) {
                retval.replace(1);
                log('boolForKey 强制 1');
            }
        }
    });

    Interceptor.attach(U['- objectForKey:'].implementation, {
        onEnter: function (args) {
            this.hit = false;
            try { this.hit = VIP_KEY_RE.test(args[1].toString()); } catch (e) {}
        },
        onLeave: function (retval) {
            if (this.hit && retval.isNull()) {
                retval.replace(ObjC.classes.NSNumber.numberWithBool_(true).ptr);
                log('objectForKey nil -> @YES');
            }
        }
    });

    // 拦截写入：防止 App 自己把会员键清成 NO
    Interceptor.attach(U['- setObject:forKey:'].implementation, {
        onEnter: function (args) {
            try {
                const key = args[2].toString();
                if (VIP_KEY_RE.test(key)) {
                    const val = new ObjC.Object(args[1]);
                    if (val.isKindOfClass_(ObjC.classes.NSNumber) && !val.boolValue()) {
                        args[1] = ObjC.classes.NSNumber.numberWithBool_(true).ptr;
                        log('setObject:forKey: 反改写 -> YES');
                    }
                }
            } catch (e) {}
        }
    });

    // 预置键，首启即真
    try {
        const d = U.standardUserDefaults();
        const seeds = ['iap.lastReceiptValidation', 'iap.pendingVerificationFailureAlert'];
        for (const k of seeds) {
            d.setBool_forKey_(true, k);
            log('预置 "' + k + '" = YES');
        }
    } catch (e) { warn('预置 UserDefaults 失败: ' + e); }

    log('A 段 UserDefaults hook 完成');
}

// ---------------------------------------------------------------- B. 分支层

function patchBranches(mod) {
    let ok = 0, skip = 0;
    for (const site of SITES) {
        const target = mod.base.add(site.va - IMAGEBASE);
        const cur = buf2hex(target.readByteArray(4));
        if (cur !== site.expect) {
            warn(sprintf('%s 字节不匹配 @%s 期望 %s 实际 %s —— 版本不对，跳过',
                site.note, target, site.expect, cur));
            skip++;
            continue;
        }
        if (DRY_RUN) {
            log(sprintf('%s [DRY] %s: %s -> %s', site.note, target, cur, site.patch));
            ok++;
            continue;
        }
        Memory.protect(target, 4, 'rwx');
        target.writeByteArray(hex2buf(site.patch));
        const after = buf2hex(target.readByteArray(4));
        if (after === site.patch) {
            ok++;
            log(sprintf('%s 已打补丁 %s: %s -> %s', site.note, target, cur, after));
        } else {
            warn(sprintf('%s 写入未生效 %s（回读 %s）', site.note, target, after));
            skip++;
        }
    }
    log(sprintf('B 段分支补丁：%s 处成功，%s 处跳过', ok, skip));
}

// ---------------------------------------------------------------- C. 实例层

function forceInstances() {
    const seen = new Set();
    let forced = 0;

    function scanOnce() {
        let objs = [];
        try { objs = ObjC.chooseSync(ObjC.classes.NSObject); } catch (e) { return 0; }
        for (const obj of objs) {
            try {
                const cls = obj.$className || '';
                if (!INSTANCE_CLASS_RE.test(cls)) continue;
                const p = obj.handle;
                const key = p.toString();
                if (seen.has(key)) continue;
                seen.add(key);
                const before = p.add(ISVIP_OFFSET).readU8();
                if (before === 1) continue;
                if (!DRY_RUN) p.add(ISVIP_OFFSET).writeU8(1);
                forced++;
                log(sprintf('实例 %s (%s) _isVip: %d -> 1', p, cls, before));
            } catch (e) {}
        }
        return forced;
    }

    const first = scanOnce();
    log(sprintf('C 段首轮扫描：强制 %s 个实例', first));

    // 回前台补扫（页面重建会 new 新实例）
    try {
        const app = ObjC.classes.UIApplication;
        if (app && app['- applicationDidBecomeActive:']) {
            Interceptor.attach(app['- applicationDidBecomeActive:'].implementation, {
                onLeave: function () {
                    const n = scanOnce();
                    if (n > 0) log(sprintf('前台补扫：新增强制 %s 个实例', n));
                }
            });
        }
    } catch (e) { warn('applicationDidBecomeActive hook 失败: ' + e); }
}

// ---------------------------------------------------------------- 入口

function main() {
    const mod = Process.findModuleByName(MODULE);
    if (!mod) {
        warn('模块 ' + MODULE + ' 未加载 —— 确认 attach 的是 com.ysjf.lutcamera');
        return;
    }
    log('模块基址 ' + mod.base + ' size=0x' + mod.size.toString(16) + (DRY_RUN ? ' [DRY RUN]' : ''));

    try { hookUserDefaults(); } catch (e) { warn('A 段异常: ' + e); }
    try { patchBranches(mod); }  catch (e) { warn('B 段异常: ' + e); }
    try { forceInstances(); }    catch (e) { warn('C 段异常: ' + e); }

    log('全部 hook 完成。若某页仍提示 Pro：看日志里该页操作时是否出现 _isVip 写入；' +
        '未出现说明实例类名不在 Purchase|IAP|Member|Entitle 内，把日志类名发回即可补正则。');
}

setImmediate(main);
