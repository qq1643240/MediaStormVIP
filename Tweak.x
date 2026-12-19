// MediaStormVIP — 飓风相机 (com.ysjf.lutcamera) 2.0.9 全权益解锁
// v5：修复"没解锁"。v4 仅在启动后 1.5~9s 扫几次，若 PurchasedManager 实例是进入订阅页才懒创建则错过。
//     v5：持续轮询扫描（首段 0.5s×40 + 2s×120）+ 每次页面 viewDidAppear 补扫 + 回前台补扫 +
//     命中实例详情/字节 dump 写入设备日志文件，方便一次定位。安全策略同 v4（64位 mach_vm_region + 纯 isa 比对 + 跳过主镜像 + 0/1 守卫）。其余 A/B/D 保留。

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
#import <unistd.h>

#define MSVIP_IMAGEBASE 0x100000000ULL
#define MSVIP_ISVIP_OFF 0x10
#define MSVIP_MAXREG    8192

static NSRegularExpression *gVipRe = nil;
static NSRegularExpression *gFailRe = nil;
static uintptr_t g_rs[MSVIP_MAXREG], g_re[MSVIP_MAXREG]; static int g_rn = 0;
static uintptr_t g_ws[MSVIP_MAXREG], g_we[MSVIP_MAXREG]; static int g_wn = 0;
static int g_dumped = 0;

static NSString *msvipLogPath(void) {
    static NSString *p = nil; static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        p = [docs stringByAppendingPathComponent:@"msvip.log"];
    });
    return p;
}
static void flog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[MSVIP] %@", s);
    NSString *path = msvipLogPath();
    FILE *f = fopen(path.UTF8String, "a");
    if (f) { fprintf(f, "%s\n", s.UTF8String); fclose(f); }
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
    for (size_t i = 0; i < n; i++) { unsigned int b = 0; sscanf([[hex substringWithRange:NSMakeRange(i*2,2)] UTF8String], "%x", &b); out[i] = (uint8_t)b; }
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
    if (vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY) != KERN_SUCCESS) return NO;
    memcpy(addr, bytes, len); sys_icache_invalidate(addr, len); return YES;
}
static void msvipApplyBranches(void) {
    uint64_t base = (uint64_t)_dyld_get_image_header(0);
    if (!base) { flog(@"B: 主镜像基址为空"); return; }
    int ok=0, already=0, skip=0;
    for (size_t i=0;i<sizeof(gSites)/sizeof(gSites[0]);i++) {
        uint8_t exp[4], pat[4];
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].expect], exp, 4);
        msvipHexToBytes([NSString stringWithUTF8String:gSites[i].patched], pat, 4);
        void *target=(void*)(base+(gSites[i].va-MSVIP_IMAGEBASE));
        if (memcmp(target,pat,4)==0){already++;continue;}
        if (memcmp(target,exp,4)!=0){flog(@"B: %s 字节不匹配(版本不符) @%p",gSites[i].note,target);skip++;continue;}
        if (msvipPatchBytes(target,pat,4)&&memcmp(target,pat,4)==0){ok++;} else {flog(@"B: %s 写入失败",gSites[i].note);skip++;}
    }
    flog(@"B 段：%d 新打 / %d 已补 / %d 跳过", ok, already, skip);
}

// ---------------------------------------------------------------- C: 安全堆扫描

static Class msvipTargetClass(void) {
    Class t = objc_getClass("_TtC16MediaStormCamera16PurchasedManager");
    if (t) return t;
    int n = objc_getClassList(NULL, 0); if (n <= 0) return NULL;
    Class *cs = (Class *)malloc(sizeof(Class)*n); n = objc_getClassList(cs,n); Class r=NULL;
    for (int i=0;i<n;i++){ const char*cn=class_getName(cs[i]); if(cn&&strstr(cn,"PurchasedManager")){r=cs[i];break;} }
    free(cs); return r;
}
static uintptr_t msvipStripP(uintptr_t p) {
#if defined(__arm64e__)
    return p & 0x0000000FFFFFFFFFULL;
#else
    return p & 0x000000FFFFFFFFFFULL;
#endif
}
extern kern_return_t mach_vm_region(vm_map_t target_task, uint64_t *address, uint64_t *size,
                                    vm_region_flavor_t flavor, vm_region_info_t info,
                                    mach_msg_type_number_t *infoCnt, mach_port_t *object_name);
static int msvipInRanges(uintptr_t p, uintptr_t *rs, uintptr_t *re, int n) {
    for (int i=0;i<n;i++) if (p>=rs[i] && p+8<=re[i]) return 1; return 0;
}
static void msvipCollectRegions(void) {
    g_rn=0; g_wn=0; uint64_t a=0;
    while (1) {
        uint64_t sz=0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt=VM_REGION_BASIC_INFO_COUNT_64; mach_port_t ob=MACH_PORT_NULL;
        if (mach_vm_region(mach_task_self(),&a,&sz,VM_REGION_BASIC_INFO_64,(vm_region_info_t)&info,&cnt,&ob)!=KERN_SUCCESS) break;
        int p=info.protection;
        if ((p&VM_PROT_READ)  && g_rn<MSVIP_MAXREG){g_rs[g_rn]=(uintptr_t)a; g_re[g_rn]=(uintptr_t)(a+sz); g_rn++;}
        if ((p&VM_PROT_WRITE) && g_wn<MSVIP_MAXREG){g_ws[g_wn]=(uintptr_t)a; g_we[g_wn]=(uintptr_t)(a+sz); g_wn++;}
        uint64_t nxt=a+sz; if (nxt<=a) break; a=nxt;
    }
}
static int msvipForceScan(void) {
    Class target = msvipTargetClass();
    if (!target) { static int w=0; if(!w){w=1; flog(@"C: PurchasedManager 非 ObjC 可见/未就绪，跳过");} return -1; }
    uintptr_t meta = msvipStripP((uintptr_t)target);
    uintptr_t imgLo = (uintptr_t)_dyld_get_image_header(0);
    uintptr_t imgHi = imgLo + 0xD00000ULL;
    msvipCollectRegions();
    int seen=0, forced=0; uint64_t budget=256ULL*1024*1024; uint64_t a=0;
    while (budget>0) {
        uint64_t sz=0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt=VM_REGION_BASIC_INFO_COUNT_64; mach_port_t ob=MACH_PORT_NULL;
        if (mach_vm_region(mach_task_self(),&a,&sz,VM_REGION_BASIC_INFO_64,(vm_region_info_t)&info,&cnt,&ob)!=KERN_SUCCESS) break;
        int p=info.protection;
        int inImg = ((uintptr_t)a<imgHi) && ((uintptr_t)(a+sz)>imgLo);
        if ((p&VM_PROT_READ)&&(p&VM_PROT_WRITE)&&!(p&VM_PROT_EXECUTE)&&sz>0&&sz<=64ULL*1024*1024&&!inImg) {
            uint8_t *q=(uint8_t*)a,*end=q+sz;
            for (; q+8<=end; q+=8) {
                uintptr_t v=*(uintptr_t*)q;
                if (v<0x100000000ULL || (v&0xF)) continue;
                if (!msvipInRanges(v,g_rs,g_re,g_rn)) continue;
                if (!msvipInRanges(v+MSVIP_ISVIP_OFF,g_ws,g_we,g_wn)) continue;
                uintptr_t isa=*(uintptr_t*)v;
                if (msvipStripP(isa)!=meta) continue;
                uint8_t *ip=(uint8_t*)v; uint8_t cur=ip[MSVIP_ISVIP_OFF];
                if (cur!=0 && cur!=1) continue;
                seen++;
                if (!g_dumped) {
                    g_dumped=1;
                    NSMutableString *hex=[NSMutableString string];
                    for (int k=0;k<0x40;k++) [hex appendFormat:@"%02x", ip[k]];
                    flog(@"C: 首个命中实例 %p 字节[0..0x40]=%@", (void*)v, hex);
                }
                if (cur!=1){ ip[MSVIP_ISVIP_OFF]=1; forced++; }
            }
            budget = budget>sz?budget-sz:0;
        }
        uint64_t nxt=a+sz; if (nxt<=a) break; a=nxt;
    }
    if (seen || forced) flog(@"C: 命中实例=%d 本次强制=%d", seen, forced);
    return forced;
}

// 持续轮询：前 40 次 0.5s，之后 120 次 2s
static void msvipScanTick(int i) {
    msvipForceScan();
    if (i < 40) dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.5*NSEC_PER_SEC)),dispatch_get_main_queue(),^{ msvipScanTick(i+1); });
    else if (i < 160) dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(2.0*NSEC_PER_SEC)),dispatch_get_main_queue(),^{ msvipScanTick(i+1); });
}

// ---------------------------------------------------------------- A: UserDefaults

static BOOL msvipIsSubclassOf(Class c, Class base) { Class s=class_getSuperclass(c); while(s){if(s==base)return YES;s=class_getSuperclass(s);} return NO; }
static BOOL msvipClassHasOwnMethod(Class cls, SEL sel) {
    unsigned n=0; Method*ms=class_copyMethodList(cls,&n); BOOL f=NO;
    for(unsigned i=0;i<n;i++) if(method_getName(ms[i])==sel){f=YES;break;} if(ms)free(ms); return f;
}
static void msvipHookUDClass(Class cls) {
    if (msvipClassHasOwnMethod(cls,@selector(boolForKey:))) {
        Method m=class_getInstanceMethod(cls,@selector(boolForKey:)); IMP orig=method_getImplementation(m);
        BOOL(^blk)(id,NSString*)=^BOOL(id self,NSString*key){
            BOOL r=((BOOL(*)(id,SEL,id))orig)(self,@selector(boolForKey:),key);
            if(msvipIsFailKey(key)) return NO;
            if(msvipIsVipKey(key)&&!r) return YES;
            return r;
        };
        method_setImplementation(m,imp_implementationWithBlock(blk));
    }
    if (msvipClassHasOwnMethod(cls,@selector(setObject:forKey:))) {
        Method m=class_getInstanceMethod(cls,@selector(setObject:forKey:)); IMP orig=method_getImplementation(m);
        void(^blk)(id,id,NSString*)=^(id self,id value,NSString*key){
            if([value isKindOfClass:[NSNumber class]]){
                if(msvipIsFailKey(key)&&[(NSNumber*)value boolValue]) value=@NO;
                else if(msvipIsVipKey(key)&&![(NSNumber*)value boolValue]) value=@YES;
            }
            ((void(*)(id,SEL,id,id))orig)(self,@selector(setObject:forKey:),value,key);
        };
        method_setImplementation(m,imp_implementationWithBlock(blk));
    }
}
static void msvipHookAllUserDefaults(void) {
    Class base=objc_getClass("NSUserDefaults"); if(!base) return;
    int n=objc_getClassList(NULL,0); if(n<=0) return;
    Class*cs=(Class*)malloc(sizeof(Class)*n); n=objc_getClassList(cs,n); int hooked=0;
    for(int i=0;i<n;i++) if(cs[i]==base||msvipIsSubclassOf(cs[i],base)){msvipHookUDClass(cs[i]);hooked++;}
    free(cs); flog(@"A 段：UserDefaults 类簇 hook %d 类", hooked);
}

// ---------------------------------------------------------------- D + 页面出现补扫

static BOOL msvipIsFailAlertText(NSString *t, NSString *m) {
    t=t?:@""; m=m?:@"";
    return [t containsString:@"验证失败"]||[m containsString:@"验证失败"]||[m containsString:@"恢复购买"]
        ||[m containsString:@"请检查 App Store"]||[m containsString:@"请检查 AppStore"];
}
%hook UIViewController
- (void)presentViewController:(UIViewController *)vc animated:(BOOL)animated completion:(void (^)(void))completion {
    if ([vc isKindOfClass:[UIAlertController class]]) {
        UIAlertController *ac=(UIAlertController*)vc;
        if (msvipIsFailAlertText(ac.title,ac.message)) { flog(@"D: 拦截验证失败弹窗 %@",ac.title); if(completion)completion(); return; }
    }
    %orig;
}
- (void)viewDidAppear:(BOOL)animated {
    %orig;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.3*NSEC_PER_SEC)),dispatch_get_main_queue(),^{ msvipForceScan(); });
}
%end
%hook UIAlertController
- (void)viewDidAppear:(BOOL)animated {
    if (msvipIsFailAlertText(self.title,self.message)) { flog(@"D: 关闭验证失败弹窗"); [self dismissViewControllerAnimated:NO completion:nil]; return; }
    %orig;
}
%end

// ---------------------------------------------------------------- 入口

%ctor {
    msvipInitRegex();
    flog(@"==== MSVIP v5 启动 pid=%d ====", getpid());
    @autoreleasepool {
        NSUserDefaults *d=[NSUserDefaults standardUserDefaults];
        [d setBool:NO  forKey:@"iap.pendingVerificationFailureAlert"];
        [d setBool:YES forKey:@"iap.lastReceiptValidation"];
    }
    msvipHookAllUserDefaults();
    msvipApplyBranches();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(1.0*NSEC_PER_SEC)),dispatch_get_main_queue(),^{ msvipScanTick(0); });
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *n){ msvipForceScan(); }];
    flog(@"日志文件：%@", msvipLogPath());
}
