// MediaStormVIP — 飓风相机 (com.ysjf.lutcamera) 2.0.9 全权益解锁
// 由 Frida vip_unlock_v2.js 移植为常驻越狱 Tweak（roothide / rootless 通用）
//
// 三条战线（对应 reference/ENTITLEMENT_AUDIT.md）：
//   A. UserDefaults 层：vip/member/pro/iap/entitle/receipt/purchase/subscri 键强制真值
//   B. 分支层：三处已静态验证的 cmp wN,#1 判定点做 inline patch（带原始字节校验）
//   C. 实例层：hook Purchase|IAP|Member|Entitle 类 init，构造后写 PurchasedManager._isVip(偏移 0x10)=1
//
// 静态依据（build 253 / 2.0.9，Observed）：
//   - PurchasedManager 元数据 0x100b9e240，fieldOffsetVector [0x10,0x18,0x20,0x28]
//   - 0x1002faff8  cmp w8,#1 (1f050071)  购买页「已开通专业版」
//   - 0x1002fb0fc  cmp w0,#1 (1f040071)  购买页登录态
//   - 0x10019fc68  cmp w8,#1 (1f050071)  专业模式 switch
//   - imagebase 0x100000000（运行期 base = _dyld_get_image_header(0)）
//
// 版本防护：每条指令写入前核对原始字节，不匹配即跳过并告警，绝不误改。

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

static NSRegularExpression *gKeyRe = nil;
static NSRegularExpression *gClsRe = nil;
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
        gKeyRe = [NSRegularExpression regularExpressionWithPattern:@"(vip|member|pro|iap|entitle|receipt|purchase|subscri)"
                                                           options:NSRegularExpressionCaseInsensitive error:nil];
        gClsRe = [NSRegularExpression regularExpressionWithPattern:@"(Purchase|IAP|Member|Entitle)"
                                                           options:NSRegularExpressionCaseInsensitive error:nil];
    });
}

static BOOL reMatch(NSRegularExpression *re, NSString *s) {
    if (!re || !s || s.length == 0) return NO;
    return [re firstMatchInString:s options:0 range:NSMakeRange(0, s.length)] != nil;
}
static BOOL isVipKey(NSString *key) { msvipInitRegex(); return reMatch(gKeyRe, key); }

// ---------------------------------------------------------------- hex utils

static void hexToBytes(NSString *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int b = 0;
        sscanf([[hex substringWithRange:NSMakeRange(i * 2, 2)] UTF8String], "%x", &b);
        out[i] = (uint8_t)b;
    }
}

// ---------------------------------------------------------------- B: 分支 inline patch

typedef struct { uint64_t va; const char *expect; const char *patch; const char *note; } MSVIPSite;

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
    int ok = 0, skip = 0;
    size_t n = sizeof(gSites) / sizeof(gSites[0]);
    for (size_t i = 0; i < n; i++) {
        uint8_t exp[4], pat[4];
        hexToBytes([NSString stringWithUTF8String:gSites[i].expect], exp, 4);
        hexToBytes([NSString stringWithUTF8String:gSites[i].patch], pat, 4);
        void *target = (void *)(base + (gSites[i].va - MSVIP_IMAGEBASE));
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
    vlog(@"B 段分支补丁：%d 成功，%d 跳过", ok, skip);
}

// ---------------------------------------------------------------- C: 实例强制

static void msvipForceObject(id obj) {
    if (!obj) return;
    msvipInitRegex();
    Class cls = object_getClass(obj);
    NSString *cn = NSStringFromClass(cls);
    if (!reMatch(gClsRe, cn)) return;
    uint8_t *p = (uint8_t *)(__bridge void *)obj;
    uint8_t before = p[MSVIP_ISVIP_OFF];
    if (before == 1) return;
    p[MSVIP_ISVIP_OFF] = 1;
    vlog(@"实例 %@ _isVip: %u -> 1", cn, before);
}

static BOOL msvipClassHasOwnMethod(Class cls, SEL sel) {
    unsigned int n = 0;
    Method *ms = class_copyMethodList(cls, &n);
    BOOL f = NO;
    for (unsigned int i = 0; i < n; i++) if (method_getName(ms[i]) == sel) { f = YES; break; }
    if (ms) free(ms);
    return f;
}

static void msvipHookInit(Class cls) {
    if (msvipClassHasOwnMethod(cls, @selector(init))) {
        Method m = class_getInstanceMethod(cls, @selector(init));
        IMP orig = method_getImplementation(m);
        id (^blk)(id) = ^id(id self) {
            id o = ((id (*)(id, SEL))orig)(self, @selector(init));
            msvipForceObject(o);
            return o;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
        vlog(@"hook -init on %@", NSStringFromClass(cls));
    }
    if (msvipClassHasOwnMethod(cls, @selector(initWithCoder:))) {
        Method m = class_getInstanceMethod(cls, @selector(initWithCoder:));
        IMP orig = method_getImplementation(m);
        id (^blk)(id, id) = ^id(id self, id coder) {
            id o = ((id (*)(id, SEL, id))orig)(self, @selector(initWithCoder:), coder);
            msvipForceObject(o);
            return o;
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
        vlog(@"hook -initWithCoder: on %@", NSStringFromClass(cls));
    }
}

static void msvipSwizzleClasses(void) {
    msvipInitRegex();
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;
    Class *classes = (Class *)malloc(sizeof(Class) * count);
    count = objc_getClassList(classes, count);
    int hit = 0;
    for (int i = 0; i < count; i++) {
        NSString *cn = NSStringFromClass(classes[i]);
        if (cn && reMatch(gClsRe, cn)) { msvipHookInit(classes[i]); hit++; }
    }
    free(classes);
    vlog(@"C 段扫描：匹配类 %d 个", hit);
}

// ---------------------------------------------------------------- A: UserDefaults hook

%hook NSUserDefaults

- (BOOL)boolForKey:(NSString *)key {
    BOOL r = %orig;
    if (isVipKey(key) && !r) { vlog(@"boolForKey %@ -> YES", key); return YES; }
    return r;
}

- (id)objectForKey:(NSString *)key {
    id r = %orig;
    if (isVipKey(key) && r == nil) { vlog(@"objectForKey %@ nil -> @YES", key); return @YES; }
    return r;
}

- (void)setObject:(id)value forKey:(NSString *)key {
    if (isVipKey(key) && [value isKindOfClass:[NSNumber class]] && ![value boolValue]) {
        vlog(@"setObject:forKey: %@ 反改写 -> YES", key);
        value = @YES;
    }
    %orig(value, key);
}

%end

// ---------------------------------------------------------------- 入口

%ctor {
    msvipInitRegex();
    @autoreleasepool {
        NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
        NSArray *seeds = @[ @"iap.lastReceiptValidation", @"iap.pendingVerificationFailureAlert" ];
        for (NSString *k in seeds) {
            [d setBool:YES forKey:k];
            vlog(@"预置 %@ = YES", k);
        }
    }
    msvipApplyBranches();
    msvipSwizzleClasses();
    // 延迟补扫，覆盖加载较晚的类
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ msvipSwizzleClasses(); });
}
