// MediaStormVIP — 飓风相机 (com.ysjf.lutcamera) 2.0.9 全权益解锁
// v2：修复「会员验证失败」弹窗 + 收敛实例强制范围 + 类簇 UserDefaults 兼容 + UI 兜底拦截
//
// 根因（v1 -> v2）：v1 把 UserDefaults 里所有 iap* 布尔（含 iap.pendingVerificationFailureAlert）
// 强行置 YES，等于告诉 App「存在未读的验证失败告警」，于是启动即弹「会员验证失败」。
// v2：失败标志类键一律强制 NO 并拦截写入 YES；失败标志种子改 NO；仅对会员权益键置 YES。
//
// 四条战线：
//   A. UserDefaults（类簇兼容，动态 swizzle NSUserDefaults 及全部子类）：
//        会员键(vip|member|pro|iap|entitle|receipt|purchase|subscri) -> YES
//        失败/告警键(含 fail)                                   -> NO（写 YES 也压回 NO）
//   B. 分支 inline patch：三处 cmp wN,#1 -> mov wN,#1（写前核对原始字节；若已是 patched 字节则跳过）
//   C. 实例层：仅 PurchasedManager，-init / -initWithCoder: 后写 _isVip(偏移 0x10)=1
//   D. UI 兜底：拦截含「验证失败 / 恢复购买 / 请检查 App Store」的 UIAlertController/UIAlertView
//
// 版本：build 253 / 2.0.9，imagebase 0x100000000，运行期 base=_dyld_get_image_header(0)

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <substrate.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <libkern/OSCacheControl.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>

#define MSVIP_IMAGEBASE 0x100000000ULL
#define MSVIP_ISVIP_OFF 0x10

static NSRegularExpression *gVipRe = nil;
static NSRegularExpression *gFailRe = nil;
static NSRegularExpression *gPurchasedRe = nil;
static NSMutableSet      *gHookedClasses = nil;
static BOOL gDryRun = NO;

static void vlog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[MSVIP] %@", s);
}

static void msvipInitRegex(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gVipRe       = [NSRegularExpression regularExpressionWithPattern:@"(vip|member|pro|iap|entitle|receipt|purchase|subscri)"
                                                                 options:NSRegularExpressionCaseInsensitive error:nil];
        gFailRe      = [NSRegularExpression regularExpressionWithPattern:@"(fail)"
                                                                 options:NSRegularExpressionCaseInsensitive error:nil];
        gPurchasedRe = [NSRegularExpression regularExpressionWithPattern:@"PurchasedManager"
                                                                 options:NSRegularExpressionCaseInsensitive error:nil];
        gHookedClasses = [NSMutableSet set];
    });
}

static BOOL msvipMatches(NSRegularExpression *re, NSString *s) {
    if (!re || !s || s.length == 0) return NO;
    return [re firstMatchInString:s options:0 range:NSMakeRange(0, s.length)] != nil;
}

// 失败/告警键：优先判否
static BOOL msvipIsFailKey(NSString *key) { msvipInitRegex(); return msvipMatches(gFailRe, key); }
// 会员权益键：失败键除外
static BOOL msvipIsVipKey(NSString *key)  { msvipInitRegex(); return msvipMatches(gVipRe, key) && !msvipMatches(gFailRe, key); }

// ---------------------------------------------------------------- hex utils

static void msvipHexToBytes(NSString *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int b = 0;
        sscanf([[hex substringWithRange:NSMakeRange(i * 2, 2)] UTF8String], "%x", &b);
        out[i] = (uint8_t)b;
    }
}

// ---------------------------------------------------------------- B: 分支 inline patch

typedef struct { uint64_t va; const char *expect; const char *patched; const char *note; } MSVIPSite;

static MSVIPSite gSites[] = {
    { 0x1002faff8ULL, "1f050071", "28008052", "购买页-已开通专业版 (cmp w8,#1 -> mov w8,#1)" },
    { 0x1002fb0fcULL, "1f040071", "20008052", "购买页-登录态 (cmp w0,#1 -> mov w0,#1)" },
    { 0x10019fc68ULL, "1f050071", "28008052", "专业模式-switch (cmp w8,#1 -> mov w8,#1)" },
};

static BOOL msvipPatchBytes(void *addr, const uint8_t *bytes, size_t len) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) { vlog(@"vm_protect 失败 @%p kr=%d", addr, kr); return NO; }
    memcpy(addr, bytes, len);
    sys_icache_invalidate(addr, len);
    return YES;
}

static void msvipApplyBranches(void) {
    uint64_t base = (uint64_t)_dyld_get_image_header(0);
    if (!base) { vlog(@"主镜像基址为空，跳过 B 段"); return; }
    int ok = 0, already = 0, skip = 0;
    size_t n = sizeof(gSites) / sizeof(gSites[0]);
    for (size_t i = 0; i < n; i++) {
        uint8_t exp[4], pat[4];
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].expect], exp, 4);
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].patched], pat, 4);
        void *target = (void *)(base + (gSites[i].va - MSVIP_IMAGEBASE));
        if (memcmp(target, pat, 4) == 0) { vlog(@"%s 已是补丁态，跳过 @%p", gSites[i].note, target); already++; continue; }
        if (memcmp(target, exp, 4) != 0) {
            vlog(@"%s 字节不匹配 @%p —— 版本不符，跳过", gSites[i].note, target);
            skip++; continue;
        }
        if (gDryRun) { vlog(@"%s [DRY] @%p", gSites[i].note, target); ok++; continue; }
        if (msvipPatchBytes(target, pat, 4) && memcmp(target, pat, 4) == 0) {
            vlog(@"%s 已打补丁 @%p", gSites[i].note, target); ok++;
        } else {
            vlog(@"%s 写入未生效 @%p", gSites[i].note, target); skip++;
        }
    }
    vlog(@"B 段：%d 新打 / %d 已补 / %d 跳过", ok, already, skip);
}

// ---------------------------------------------------------------- C: 实例强制（仅 PurchasedManager）

static BOOL msvipClassHasOwnMethod(Class cls, SEL sel) {
    unsigned int n = 0;
    Method *ms = class_copyMethodList(cls, &n);
    BOOL f = NO;
    for (unsigned int i = 0; i < n; i++) if (method_getName(ms[i]) == sel) { f = YES; break; }
    if (ms) free(ms);
    return f;
}

static void msvipForceVipObject(id obj) {
    if (!obj) return;
    msvipInitRegex();
    Class cls = object_getClass(obj);
    NSString *cn = NSStringFromClass(cls);
    if (!msvipMatches(gPurchasedRe, cn)) return;   // 仅 PurchasedManager，偏移 0x10 才对应 _isVip
    uint8_t *p = (uint8_t *)(__bridge void *)obj;
    uint8_t before = p[MSVIP_ISVIP_OFF];
    if (before == 1) return;
    p[MSVIP_ISVIP_OFF] = 1;
    vlog(@"PurchasedManager(%@) _isVip: %u -> 1", cn, before);
}

static void msvipHookInitForClass(Class cls) {
    NSString *key = [NSString stringWithFormat:@"%@", NSStringFromClass(cls)];
    if ([gHookedClasses containsObject:key]) return;
    [gHookedClasses addObject:key];

    if (msvipClassHasOwnMethod(cls, @selector(init))) {
        Method m = class_getInstanceMethod(cls, @selector(init));
        IMP orig = method_getImplementation(m);
        id (^blk)(id) = ^id(id self) {
            id o = ((id (*)(id, SEL))orig)(self, @selector(init));
            msvipForceVipObject(o);
            return o;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
        vlog(@"hook -init on %@", key);
    }
    if (msvipClassHasOwnMethod(cls, @selector(initWithCoder:))) {
        Method m = class_getInstanceMethod(cls, @selector(initWithCoder:));
        IMP orig = method_getImplementation(m);
        id (^blk)(id, id) = ^id(id self, id coder) {
            id o = ((id (*)(id, SEL, id))orig)(self, @selector(initWithCoder:), coder);
            msvipForceVipObject(o);
            return o;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
        vlog(@"hook -initWithCoder: on %@", key);
    }
}

static void msvipSwizzlePurchasedClasses(void) {
    msvipInitRegex();
    Class target = objc_getClass("_TtC16MediaStormCamera16PurchasedManager");
    if (!target) {
        int count = objc_getClassList(NULL, 0);
        if (count > 0) {
            Class *cs = (Class *)malloc(sizeof(Class) * count);
            count = objc_getClassList(cs, count);
            for (int i = 0; i < count; i++) {
                NSString *cn = NSStringFromClass(cs[i]);
                if (cn && msvipMatches(gPurchasedRe, cn)) { target = cs[i]; break; }
            }
            free(cs);
        }
    }
    if (!target) { vlog(@"C 段：未找到 PurchasedManager 类"); return; }
    msvipHookInitForClass(target);
    vlog(@"C 段：已处理 %@", NSStringFromClass(target));
}

// ---------------------------------------------------------------- A: UserDefaults（类簇兼容，动态 swizzle）

static BOOL msvipIsSubclassOf(Class c, Class base) {
    Class s = class_getSuperclass(c);
    while (s) { if (s == base) return YES; s = class_getSuperclass(s); }
    return NO;
}

static void msvipHookUDClass(Class cls) {
    if (msvipClassHasOwnMethod(cls, @selector(boolForKey:))) {
        Method m = class_getInstanceMethod(cls, @selector(boolForKey:));
        IMP orig = method_getImplementation(m);
        BOOL (^blk)(id, NSString *) = ^BOOL(id self, NSString *key) {
            BOOL r = ((BOOL (*)(id, SEL, id))orig)(self, @selector(boolForKey:), key);
            if (msvipIsFailKey(key)) { if (r) vlog(@"boolForKey %@ (fail-key) -> NO", key); return NO; }
            if (msvipIsVipKey(key) && !r) { vlog(@"boolForKey %@ -> YES", key); return YES; }
            return r;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    }
    if (msvipClassHasOwnMethod(cls, @selector(objectForKey:))) {
        Method m = class_getInstanceMethod(cls, @selector(objectForKey:));
        IMP orig = method_getImplementation(m);
        id (^blk)(id, NSString *) = ^id(id self, NSString *key) {
            id r = ((id (*)(id, SEL, id))orig)(self, @selector(objectForKey:), key);
            if (msvipIsFailKey(key)) { if (r != nil && ![r isKindOfClass:[NSNumber class]]) return r; return @NO; }
            if (msvipIsVipKey(key) && r == nil) { vlog(@"objectForKey %@ nil -> @YES", key); return @YES; }
            return r;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    }
    if (msvipClassHasOwnMethod(cls, @selector(setObject:forKey:))) {
        Method m = class_getInstanceMethod(cls, @selector(setObject:forKey:));
        IMP orig = method_getImplementation(m);
        void (^blk)(id, id, NSString *) = ^(id self, id value, NSString *key) {
            if ([value isKindOfClass:[NSNumber class]]) {
                if (msvipIsFailKey(key) && [(NSNumber *)value boolValue]) {
                    vlog(@"setObject %@ true -> 压回 NO", key); value = @NO;
                } else if (msvipIsVipKey(key) && ![(NSNumber *)value boolValue]) {
                    vlog(@"setObject %@ false -> 反写 YES", key); value = @YES;
                }
            }
            ((void (*)(id, SEL, id, id))orig)(self, @selector(setObject:forKey:), value, key);
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    }
}

static void msvipHookAllUserDefaults(void) {
    Class base = objc_getClass("NSUserDefaults");
    if (!base) { vlog(@"NSUserDefaults 不存在，跳过 A 段"); return; }
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;
    Class *cs = (Class *)malloc(sizeof(Class) * count);
    count = objc_getClassList(cs, count);
    int hooked = 0;
    for (int i = 0; i < count; i++) {
        Class c = cs[i];
        if (c == base || msvipIsSubclassOf(c, base)) { msvipHookUDClass(c); hooked++; }
    }
    free(cs);
    vlog(@"A 段：UserDefaults 类簇已 hook %d 个类", hooked);
}

// ---------------------------------------------------------------- D: UI 兜底拦截

static BOOL msvipIsFailAlertText(NSString *t, NSString *m) {
    t = t ?: @""; m = m ?: @"";
    return [t containsString:@"验证失败"] || [m containsString:@"验证失败"]
        || [m containsString:@"恢复购买"] || [m containsString:@"请检查 App Store"]
        || [m containsString:@"请检查 AppStore"];
}

%hook UIViewController
- (void)presentViewController:(UIViewController *)vc animated:(BOOL)animated completion:(void (^)(void))completion {
    if ([vc isKindOfClass:[UIAlertController class]]) {
        UIAlertController *ac = (UIAlertController *)vc;
        if (msvipIsFailAlertText(ac.title, ac.message)) {
            vlog(@"D 段：拦截验证失败弹窗(不展示) title=%@", ac.title);
            if (completion) completion();
            return;
        }
    }
    %orig;
}
%end

%hook UIAlertController
- (void)viewDidAppear:(BOOL)animated {
    if (msvipIsFailAlertText(self.title, self.message)) {
        vlog(@"D 段：验证失败弹窗已出现，强制关闭 title=%@", self.title);
        [self dismissViewControllerAnimated:NO completion:nil];
        return;
    }
    %orig;
}
%end

%hook UIAlertView
- (void)show {
    if (msvipIsFailAlertText([self title], [self message])) {
        vlog(@"D 段：拦截 UIAlertView 验证失败弹窗");
        return;
    }
    %orig;
}
%end

// ---------------------------------------------------------------- 入口

%ctor {
    msvipInitRegex();
    @autoreleasepool {
        NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
        [d setBool:NO  forKey:@"iap.pendingVerificationFailureAlert"];   // 关键：清掉「未读验证失败告警」
        [d setBool:YES forKey:@"iap.lastReceiptValidation"];
        vlog(@"预置：pendingVerificationFailureAlert=NO, lastReceiptValidation=YES");
    }
    msvipHookAllUserDefaults();     // A
    msvipApplyBranches();           // B
    msvipSwizzlePurchasedClasses(); // C
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        msvipSwizzlePurchasedClasses();
        vlog(@"启动完成，若仍异常请看以上 [MSVIP] 日志定位 A/B/C/D 段");
    });
}
