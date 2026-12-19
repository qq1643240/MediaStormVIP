// MediaStormVIP — 飓风相机 (com.ysjf.lutcamera) 2.0.9 全权益解锁
// v4：修复 v3 闪退。原因：v3 用 vm_address_t(32位截断)+object_getClass(垃圾 isa 解引用) 遍历堆导致崩溃。
//     v4 改为 64 位 mach_vm_region + 纯 isa 掩码比对（不再 object_getClass）+ 跳过主镜像 + 只写 0/1 字节守卫。
//
// 四条战线：
//   A. UserDefaults（类簇兼容）：会员键 -> YES；失败/告警键(含 fail) -> NO
//   B. 分支 inline patch：三处 cmp wN,#1 -> mov wN,#1（写前核对原始字节；已补则跳过）
//   C. 安全堆扫描：仅在 PurchasedManager 为 ObjC 可见时，遍历可写堆找 isa==该类 的实例，写 +0x10=1
//      - 不调用 object_getClass；只用 64 位 mach_vm_region；跳过主镜像段；候选须 16 对齐且 0x10 现值为 0/1
//   D. UI 兜底：拦截含「验证失败/恢复购买/请检查 App Store」的弹窗

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <substrate.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <libkern/OSCacheControl.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <stdint.h>

#define MSVIP_IMAGEBASE 0x100000000ULL
#define MSVIP_ISVIP_OFF 0x10
#define MSVIP_MAXREG    8192

static NSRegularExpression *gVipRe = nil;
static NSRegularExpression *gFailRe = nil;

static uintptr_t g_rs[MSVIP_MAXREG], g_re[MSVIP_MAXREG]; static int g_rn = 0;
static uintptr_t g_ws[MSVIP_MAXREG], g_we[MSVIP_MAXREG]; static int g_wn = 0;

static void vlog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[MSVIP] %@", s);
}

static void msvipInitRegex(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gVipRe  = [NSRegularExpression regularExpressionWithPattern:@"(vip|member|pro|iap|entitle|receipt|purchase|subscri)"
                                                            options:NSRegularExpressionCaseInsensitive error:nil];
        gFailRe = [NSRegularExpression regularExpressionWithPattern:@"(fail)"
                                                            options:NSRegularExpressionCaseInsensitive error:nil];
    });
}
static BOOL msvipMatches(NSRegularExpression *re, NSString *s) {
    if (!re || !s || s.length == 0) return NO;
    return [re firstMatchInString:s options:0 range:NSMakeRange(0, s.length)] != nil;
}
static BOOL msvipIsFailKey(NSString *key) { msvipInitRegex(); return msvipMatches(gFailRe, key); }
static BOOL msvipIsVipKey(NSString *key)  { msvipInitRegex(); return msvipMatches(gVipRe, key) && !msvipMatches(gFailRe, key); }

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
    { 0x1002faff8ULL, "1f050071", "28008052", "购买页-已开通专业版" },
    { 0x1002fb0fcULL, "1f040071", "20008052", "购买页-登录态" },
    { 0x10019fc68ULL, "1f050071", "28008052", "专业模式-switch" },
};
static BOOL msvipPatchBytes(void *addr, const uint8_t *bytes, size_t len) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    if (vm_protect(mach_task_self(), page, vm_page_size, false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) return NO;
    memcpy(addr, bytes, len);
    sys_icache_invalidate(addr, len);
    return YES;
}
static void msvipApplyBranches(void) {
    uint64_t base = (uint64_t)_dyld_get_image_header(0);
    if (!base) { vlog(@"B: 主镜像基址为空"); return; }
    int ok = 0, already = 0, skip = 0;
    for (size_t i = 0; i < sizeof(gSites)/sizeof(gSites[0]); i++) {
        uint8_t exp[4], pat[4];
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].expect], exp, 4);
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].patched], pat, 4);
        void *target = (void *)(base + (gSites[i].va - MSVIP_IMAGEBASE));
        if (memcmp(target, pat, 4) == 0) { already++; continue; }
        if (memcmp(target, exp, 4) != 0) { vlog(@"B: %s 字节不匹配（版本不符）", gSites[i].note); skip++; continue; }
        if (msvipPatchBytes(target, pat, 4) && memcmp(target, pat, 4) == 0) { ok++; }
        else { vlog(@"B: %s 写入失败", gSites[i].note); skip++; }
    }
    vlog(@"B 段：%d 新打 / %d 已补 / %d 跳过", ok, already, skip);
}

// ---------------------------------------------------------------- C: 安全堆扫描

static Class msvipTargetClass(void) {
    Class t = objc_getClass("_TtC16MediaStormCamera16PurchasedManager");
    if (t) return t;
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return NULL;
    Class *cs = (Class *)malloc(sizeof(Class) * n);
    n = objc_getClassList(cs, n);
    Class r = NULL;
    for (int i = 0; i < n; i++) {
        const char *cn = class_getName(cs[i]);
        if (cn && strstr(cn, "PurchasedManager")) { r = cs[i]; break; }
    }
    free(cs);
    return r;
}

static uintptr_t msvipStripP(uintptr_t p) {
#if defined(__arm64e__)
    return p & 0x0000000FFFFFFFFFULL;
#else
    return p & 0x000000FFFFFFFFFFULL;
#endif
}

// iOS SDK 未提供 mach_vm.h；直接声明 64 位 mach_vm_region（libSystem 导出）
extern kern_return_t mach_vm_region(vm_map_t target_task, uint64_t *address, uint64_t *size,
                                    vm_region_flavor_t flavor, vm_region_info_t info,
                                    mach_msg_type_number_t *infoCnt, mach_port_t *object_name);

static int msvipInRanges(uintptr_t p, uintptr_t *rs, uintptr_t *re, int n) {
    for (int i = 0; i < n; i++) if (p >= rs[i] && p + 8 <= re[i]) return 1;
    return 0;
}

static void msvipCollectRegions(void) {
    g_rn = 0; g_wn = 0;
    uint64_t a = 0;
    while (1) {
        uint64_t sz = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t ob = MACH_PORT_NULL;
        if (mach_vm_region(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &ob) != KERN_SUCCESS) break;
        int p = info.protection;
        if ((p & VM_PROT_READ)  && g_rn < MSVIP_MAXREG) { g_rs[g_rn] = (uintptr_t)a; g_re[g_rn] = (uintptr_t)(a + sz); g_rn++; }
        if ((p & VM_PROT_WRITE) && g_wn < MSVIP_MAXREG) { g_ws[g_wn] = (uintptr_t)a; g_we[g_wn] = (uintptr_t)(a + sz); g_wn++; }
        uint64_t nxt = a + sz;
        if (nxt <= a) break;
        a = nxt;
    }
}

static int msvipForceScan(void) {
    Class target = msvipTargetClass();
    static int warned = 0;
    if (!target) { if (!warned) { warned = 1; vlog(@"C: PurchasedManager 非 ObjC 可见/未就绪，跳过强制"); } return -1; }
    uintptr_t meta  = msvipStripP((uintptr_t)target);
    uintptr_t imgLo = (uintptr_t)_dyld_get_image_header(0);
    uintptr_t imgHi = imgLo + 0xD00000ULL;   // 跳过主镜像各段（含 __DATA，避免误命中类引用）
    msvipCollectRegions();
    int seen = 0, forced = 0;
    uint64_t budget = 256ULL * 1024 * 1024;
    uint64_t a = 0;
    while (budget > 0) {
        uint64_t sz = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t ob = MACH_PORT_NULL;
        if (mach_vm_region(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &ob) != KERN_SUCCESS) break;
        int p = info.protection;
        int inImg = ((uintptr_t)a < imgHi) && ((uintptr_t)(a + sz) > imgLo);
        if ((p & VM_PROT_READ) && (p & VM_PROT_WRITE) && !(p & VM_PROT_EXECUTE) &&
            sz > 0 && sz <= 64ULL * 1024 * 1024 && !inImg) {
            uint8_t *q = (uint8_t *)a, *end = q + sz;
            for (; q + 8 <= end; q += 8) {
                uintptr_t v = *(uintptr_t *)q;
                if (v < 0x100000000ULL || (v & 0xF)) continue;               // 16 对齐
                if (!msvipInRanges(v, g_rs, g_re, g_rn)) continue;            // v 可读
                if (!msvipInRanges(v + MSVIP_ISVIP_OFF, g_ws, g_we, g_wn)) continue; // v+0x10 可写
                uintptr_t isa = *(uintptr_t *)v;
                if (msvipStripP(isa) != meta) continue;                        // isa == 目标类
                uint8_t *ip = (uint8_t *)v;
                uint8_t cur = ip[MSVIP_ISVIP_OFF];
                if (cur != 0 && cur != 1) continue;                            // _isVip 应为 0/1，否则不是该字段
                seen++;
                if (cur != 1) { ip[MSVIP_ISVIP_OFF] = 1; forced++; }
            }
            budget = budget > sz ? budget - sz : 0;
        }
        uint64_t nxt = a + sz;
        if (nxt <= a) break;
        a = nxt;
    }
    vlog(@"C: 扫描 命中实例=%d 本次强制=%d", seen, forced);
    return forced;
}

static void msvipScheduleScans(void) {
    double delays[] = { 1.5, 2.5, 4.0, 6.0, 9.0 };
    for (int i = 0; i < (int)(sizeof(delays)/sizeof(delays[0])); i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delays[i] * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ msvipForceScan(); });
    }
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *n){ msvipForceScan(); }];
}

// ---------------------------------------------------------------- A: UserDefaults（类簇兼容）

static BOOL msvipIsSubclassOf(Class c, Class base) {
    Class s = class_getSuperclass(c);
    while (s) { if (s == base) return YES; s = class_getSuperclass(s); }
    return NO;
}
static BOOL msvipClassHasOwnMethod(Class cls, SEL sel) {
    unsigned int n = 0; Method *ms = class_copyMethodList(cls, &n); BOOL f = NO;
    for (unsigned int i = 0; i < n; i++) if (method_getName(ms[i]) == sel) { f = YES; break; }
    if (ms) free(ms);
    return f;
}
static void msvipHookUDClass(Class cls) {
    if (msvipClassHasOwnMethod(cls, @selector(boolForKey:))) {
        Method m = class_getInstanceMethod(cls, @selector(boolForKey:));
        IMP orig = method_getImplementation(m);
        BOOL (^blk)(id, NSString *) = ^BOOL(id self, NSString *key) {
            BOOL r = ((BOOL (*)(id, SEL, id))orig)(self, @selector(boolForKey:), key);
            if (msvipIsFailKey(key)) { if (r) vlog(@"boolForKey %@ (fail) -> NO", key); return NO; }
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
            if (msvipIsFailKey(key)) return (r && ![r isKindOfClass:[NSNumber class]]) ? r : @NO;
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
                if (msvipIsFailKey(key) && [(NSNumber *)value boolValue]) { value = @NO; }
                else if (msvipIsVipKey(key) && ![(NSNumber *)value boolValue]) { value = @YES; }
            }
            ((void (*)(id, SEL, id, id))orig)(self, @selector(setObject:forKey:), value, key);
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    }
}
static void msvipHookAllUserDefaults(void) {
    Class base = objc_getClass("NSUserDefaults");
    if (!base) return;
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    Class *cs = (Class *)malloc(sizeof(Class) * n);
    n = objc_getClassList(cs, n);
    int hooked = 0;
    for (int i = 0; i < n; i++) if (cs[i] == base || msvipIsSubclassOf(cs[i], base)) { msvipHookUDClass(cs[i]); hooked++; }
    free(cs);
    vlog(@"A 段：UserDefaults 类簇 hook %d 类", hooked);
}

// ---------------------------------------------------------------- D: UI 兜底

static BOOL msvipIsFailAlertText(NSString *t, NSString *m) {
    t = t ?: @""; m = m ?: @"";
    return [t containsString:@"验证失败"] || [m containsString:@"验证失败"]
        || [m containsString:@"恢复购买"] || [m containsString:@"请检查 App Store"] || [m containsString:@"请检查 AppStore"];
}
%hook UIViewController
- (void)presentViewController:(UIViewController *)vc animated:(BOOL)animated completion:(void (^)(void))completion {
    if ([vc isKindOfClass:[UIAlertController class]]) {
        UIAlertController *ac = (UIAlertController *)vc;
        if (msvipIsFailAlertText(ac.title, ac.message)) { vlog(@"D: 拦截验证失败弹窗 title=%@", ac.title); if (completion) completion(); return; }
    }
    %orig;
}
%end
%hook UIAlertController
- (void)viewDidAppear:(BOOL)animated {
    if (msvipIsFailAlertText(self.title, self.message)) { vlog(@"D: 关闭验证失败弹窗"); [self dismissViewControllerAnimated:NO completion:nil]; return; }
    %orig;
}
%end

// ---------------------------------------------------------------- 入口

%ctor {
    msvipInitRegex();
    @autoreleasepool {
        NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
        [d setBool:NO  forKey:@"iap.pendingVerificationFailureAlert"];
        [d setBool:YES forKey:@"iap.lastReceiptValidation"];
        vlog(@"预置 pendingVerificationFailureAlert=NO, lastReceiptValidation=YES");
    }
    msvipHookAllUserDefaults();   // A
    msvipApplyBranches();         // B
    msvipScheduleScans();         // C
    vlog(@"启动完成；C 段日志会给出命中实例数与是否 ObjC 可见，可用于定位");
}
