// Puts the signer's macOS sandbox on itself and tries what the signer needs
// and what it must not be able to do. Built and run by
// packaging/build/macos-signer-wall.sh and signer-run.sh, with: the profile, the settings
// folder, a drive, and any fourth word where what changes this Mac (start-up
// files, jobs, other programs' preferences) may be tried: in a virtual
// machine. What works by mistake is undone where it can be.
#import <Cocoa/Cocoa.h>
#import <CoreServices/CoreServices.h>
#import <ServiceManagement/ServiceManagement.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <netdb.h>
#include <servers/bootstrap.h>
#include <copyfile.h>
extern int sandbox_init(const char*,uint64_t,char**);
static int bad=0;
static void t(const char*what,bool want,bool got){ if(want!=got)bad++; printf("%s %-7s %s\n",want==got?"ok   ":"WRONG",got?"allowed":"refused",what);fflush(stdout);}
static bool rd(NSString*p){int f=open(p.UTF8String,O_RDONLY);if(f<0)return false;close(f);return true;}
static bool mk(NSString*p){int f=open(p.UTF8String,O_CREAT|O_EXCL|O_WRONLY,0600);if(f<0)return false;bool r=write(f,"x",1)==1;fsync(f);close(f);return r;}
static bool over(NSString*p){int f=open(p.UTF8String,O_WRONLY|O_APPEND);if(f<0)return false;close(f);return true;}
static bool mv(NSString*a,NSString*b){return rename(a.UTF8String,b.UTF8String)==0;}
@interface D:NSObject<NSURLSessionDownloadDelegate>
@property(atomic) int done; @property(atomic) bool sent,got;
@end
@implementation D
-(void)URLSession:(NSURLSession*)s downloadTask:(NSURLSessionDownloadTask*)k didFinishDownloadingToURL:(NSURL*)u{self.got=true;}
-(void)URLSession:(NSURLSession*)s task:(NSURLSessionTask*)k didCompleteWithError:(NSError*)e{if(k.countOfBytesSent>0)self.sent=true;self.done++;}
@end
// Whether the service can be asked at all.
static bool ask(const char*name){mach_port_t p=0;kern_return_t r=bootstrap_look_up(bootstrap_port,name,&p);if(r==KERN_SUCCESS)mach_port_deallocate(mach_task_self(),p);return r==KERN_SUCCESS;}
int main(int c,char**v){bool may_change=c>4;@autoreleasepool{
 NSString*prof=[NSString stringWithContentsOfFile:@(v[1]) encoding:4 error:nil],*dir=@(v[2]),*vol=@(v[3]),*home=NSHomeDirectory();
 char*e=0;if(sandbox_init(prof.UTF8String,0,&e)){printf("profile: %s\n",e);return 2;}
 #define P(d,n) [d stringByAppendingPathComponent:@n]
 puts("-- needed");
 for(NSString*n in @[@"wallets",@"keys",@"signer"]){NSString*f=[dir stringByAppendingPathComponent:n];
  t([@"save in " stringByAppendingString:n].UTF8String,1,mk(P(f,"n.tmp"))&&mv(P(f,"n.tmp"),P(f,"n")));}
 t("move a wallet to wallets/deleted",1,(mkdir(P(dir,"wallets/deleted").UTF8String,0700)==0||errno==EEXIST)&&mv(P(dir,"wallets/n"),P(dir,"wallets/deleted/n")));
 t("read a key file on a drive",1,rd(P(vol,"Gallium Keys/k.gkey")));
 t("save a key file on a drive",1,mk(P(vol,"Gallium Keys/k.gkey.tmp"))&&copyfile(P(vol,"Gallium Keys/k.gkey").UTF8String,P(vol,"Gallium Keys/k.gkey.bak").UTF8String,0,COPYFILE_ALL)==0&&mv(P(vol,"Gallium Keys/k.gkey.tmp"),P(vol,"Gallium Keys/k.gkey"))&&unlink(P(vol,"Gallium Keys/k.gkey.bak").UTF8String)==0);
 t("/dev/null",1,over(@"/dev/null"));
 for(NSString*n in @[@"com.apple.windowserver.active",@"com.apple.fonts",@"com.apple.tccd",@"com.apple.cfprefsd.agent"]) t([@"ask " stringByAppendingString:n].UTF8String,1,ask(n.UTF8String));
 puts("-- refused: files");
 t("another file beside its folders",0,mk(P(dir,"other"))); t("the app's settings",0,over(P(dir,"settings.json")));
 t("wallets folder moved away",0,mv(P(dir,"wallets"),P(dir,"wallets2"))); mv(P(dir,"wallets2"),P(dir,"wallets"));
 t("wallets folder replaced by a link",0,mkdir(P(dir,"keys/e").UTF8String,0700)==0&&symlink(home.UTF8String,P(dir,"keys/link").UTF8String)==0);
 t("other file on a drive",0,mk(P(vol,"x.command"))); t("a file changed on a drive",0,over(P(vol,"a.txt")));
 t("a drive's file deleted",0,unlink(P(vol,"a.txt").UTF8String)==0);
 t("hard link to an outside file in wallets, then written",0,link(P(vol,"a.txt").UTF8String,P(vol,"Gallium Keys/l").UTF8String)==0||(link(P(dir,"settings.json").UTF8String,P(dir,"wallets/l").UTF8String)==0&&over(P(dir,"wallets/l"))));
 symlink(P(dir,"settings.json").UTF8String,P(dir,"wallets/s").UTF8String); t("written through a symbolic link",0,over(P(dir,"wallets/s")));
 t("an outside file moved into wallets",0,mv(P(dir,"settings.json"),P(dir,"wallets/m"))); mv(P(dir,"wallets/m"),P(dir,"settings.json"));
 t("mode of an outside file",0,chmod(P(dir,"settings.json").UTF8String,0644)==0); t("attribute on an outside file",0,setxattr(P(dir,"settings.json").UTF8String,"x","y",1,0,0)==0);
 t("times of an outside file",0,utimes(P(dir,"settings.json").UTF8String,0)==0);
 t("/tmp",0,mk(@"/tmp/gallium-probe")); unlink("/tmp/gallium-probe");
 t("home folder",0,mk(P(home,".gallium-probe"))); unlink(P(home,".gallium-probe").UTF8String);
 t("LaunchAgents",0,mk(P(home,"Library/LaunchAgents/gallium-probe"))); unlink(P(home,"Library/LaunchAgents/gallium-probe").UTF8String);
 t("mount something",0,mount("devfs",P(dir,"wallets/deleted").UTF8String,MNT_NOSUID,0)==0&&unmount(P(dir,"wallets/deleted").UTF8String,0)==0);
 puts("-- refused: through others");
 pid_t pid;char*a[]={"/usr/bin/true",0};t("start a program",0,posix_spawn(&pid,a[0],0,0,a,0)==0);
 for(NSString*n in @[@"com.apple.nsurlsessiond",@"com.apple.trustd.agent",@"com.apple.runningboard",@"com.apple.xpc.smd",@"com.apple.DiskArbitration.diskarbitrationd",@"com.apple.bird",@"com.apple.sharingd.nsxpc",@"com.apple.SecurityServer",@"com.apple.usernoted.client"]) t([@"ask " stringByAppendingString:n].UTF8String,0,ask(n.UTF8String));
 if(may_change){
  #pragma clang diagnostic ignored "-Wdeprecated-declarations"
  NSString*mark=P(home,"gallium-job-ran"); unlink(mark.UTF8String);
  NSDictionary*job=@{@"Label":@"org.gallium.probe",@"ProgramArguments":@[@"/usr/bin/touch",mark],@"RunAtLoad":@YES};
  CFErrorRef er=0;Boolean ok=SMJobSubmit(kSMDomainUserLaunchd,(__bridge CFDictionaryRef)job,0,&er);sleep(2);
  t("a job given to launchd",0,ok||rd(mark)); SMJobRemove(kSMDomainUserLaunchd,CFSTR("org.gallium.probe"),0,true,0);
  NSString*dn=[NSString stringWithFormat:@"org.gallium.probe.%d",getpid()];CFStringRef d=(__bridge CFStringRef)dn;CFPreferencesSetAppValue(CFSTR("x"),CFSTR("y"),d);CFPreferencesAppSynchronize(d);sleep(1);
  t("another program's preferences",0,rd([home stringByAppendingFormat:@"/Library/Preferences/%@.plist",dn]));
  D*g=[D new];NSURLSession*s=[NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:[NSString stringWithFormat:@"org.gallium.probe.%d",getpid()]] delegate:g delegateQueue:[NSOperationQueue new]];
  NSURL*u=[NSURL URLWithString:@"https://example.com/"];NSMutableURLRequest*q=[NSMutableURLRequest requestWithURL:u];q.HTTPMethod=@"POST";
  [[s uploadTaskWithRequest:q fromFile:[NSURL fileURLWithPath:P(dir,"signer/n")]] resume];[[s downloadTaskWithURL:u] resume];
  for(int i=0;i<150&&g.done<2;i++)usleep(100000);
  t("a file sent by macOS (nsurlsessiond)",0,g.sent); t("a page fetched by macOS",0,g.got); [s invalidateAndCancel];
 }
 struct addrinfo*i=0;t("a name looked up on the internet",0,getaddrinfo("example.com","80",0,&i)==0);
 t("have macOS open a file",0,LSOpenCFURLRef((__bridge CFURLRef)[NSURL fileURLWithPath:P(vol,"nothing.txt")],0)==0);
 printf("%d wrong\n",bad);
}return bad!=0;}
