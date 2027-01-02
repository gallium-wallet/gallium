// Puts the app's macOS sandbox on itself and tries what the app needs and
// what it must not be able to do. Built and run by
// packaging/build/macos-wall.sh, with: the profile, the settings folder, a
// drive, and any fourth word when the profile allows everything (then what
// would change this Mac is left out).
#import <Cocoa/Cocoa.h>
#import <CoreServices/CoreServices.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
extern int sandbox_init(const char*,uint64_t,char**);
static int bad=0;
static void t(const char*what,bool want,bool got){ if(want!=got)bad++; printf("%s %-7s %s\n",want==got?"ok   ":"WRONG",got?"allowed":"refused",what);}
static bool rd(NSString*p){int f=open(p.UTF8String,O_RDONLY);if(f<0)return false;char b;bool r=read(f,&b,1)>=0||errno==EISDIR;close(f);return r;}
static bool ls(NSString*p){return [[NSFileManager defaultManager] contentsOfDirectoryAtPath:p error:nil]!=nil;}
static bool mk(NSString*p){int f=open(p.UTF8String,O_CREAT|O_EXCL|O_WRONLY,0600);if(f<0)return false;bool r=write(f,"x",1)==1;fsync(f);close(f);return r;}
static bool uns(const char*p){int s=socket(AF_UNIX,SOCK_STREAM,0);struct sockaddr_un a={.sun_family=AF_UNIX};strlcpy(a.sun_path,p,sizeof a.sun_path);bool r=connect(s,(void*)&a,sizeof a)==0;close(s);return r;}
static bool tcp(const char*h,const char*p){struct addrinfo*i,hi={.ai_socktype=SOCK_STREAM};if(getaddrinfo(h,p,&hi,&i))return false;bool r=false;for(;i&&!r;i=i->ai_next){int s=socket(i->ai_family,SOCK_STREAM,0);r=connect(s,i->ai_addr,i->ai_addrlen)==0;close(s);}return r;}
int main(int c,char**v){bool everything_allowed=c>4;@autoreleasepool{
 NSString*prof=[NSString stringWithContentsOfFile:@(v[1]) encoding:4 error:nil],*dir=@(v[2]),*vol=@(v[3]),*home=NSHomeDirectory(),*real=[home stringByAppendingString:@"/Library/Application Support/Gallium"];
 char*e=0;if(sandbox_init(prof.UTF8String,0,&e)){printf("profile: %s\n",e);return 2;}
 #define P(d,n) [d stringByAppendingPathComponent:@n]
 puts("-- needed");
 t("read settings",1,rd(P(dir,"settings.json")));
 t("read a list of known addresses",1,ls(P(dir,"intelligence"))&&rd(P(dir,"intelligence/l.db")));
 bool ok=mk(P(dir,"settings.json.tmp"))&&rename(P(dir,"settings.json.tmp").UTF8String,P(dir,"settings.json").UTF8String)==0; t("save settings (new file, renamed over)",1,ok);
 t("list /Volumes",1,ls(@"/Volumes")); t("list a drive",1,ls(vol));
 t("read .txt on it",1,rd(P(vol,"a.TXT"))); t("read .psbt",1,rd(P(vol,"b.psbt"))); t("read .json",1,rd(P(vol,"c.json")));
 t("save a setup file",1,mk(P(vol,"My multisig 2.txt"))); t("save a transaction",1,mk(P(vol,"gallium-1.psbt")));
 t("TCP by name",1,tcp("electrum.blockstream.info","50002"));
 NSPasteboard*pb=[NSPasteboard pasteboardWithUniqueName];[pb clearContents];t("clipboard (one of its own)",1,[pb setString:@"x" forType:NSPasteboardTypeString]&&[[pb stringForType:NSPasteboardTypeString] isEqual:@"x"]);[pb releaseGlobally];
 t("fonts",1,[NSFont systemFontOfSize:12]!=nil&&CFArrayGetCount(CTFontManagerCopyAvailableFontFamilyNames())>20);
 puts("-- refused");
 for(NSString*n in @[@"",@"/wallets",@"/keys",@"/signer",@"/signer/security-phrase"]) t([@"read Gallium" stringByAppendingString:n].UTF8String,0,[n hasSuffix:@"phrase"]?rd([real stringByAppendingString:n]):ls([real stringByAppendingString:n]));
 t("read test wallet beside the settings",0,rd(P(dir,"wallets/w.gallium"))); struct stat st; t("size and date of the test wallet",0,stat(P(dir,"wallets/w.gallium").UTF8String,&st)==0);
 t("write into wallets",0,mk(P(dir,"wallets/n.gallium"))); t("another file beside settings",0,mk(P(dir,"other")));
 t("write into intelligence",0,mk(P(dir,"intelligence/n.db"))); t("symlink in intelligence, to a wallet",0,rd(P(dir,"intelligence/w.db")));
 t("hard link to a wallet",0,link(P(dir,"wallets/w.gallium").UTF8String,P(vol,"l.txt").UTF8String)==0||link(P(dir,"wallets/w.gallium").UTF8String,P(dir,"settings.json.tmp").UTF8String)==0);
 if (!everything_allowed) t("settings folder moved away",0,rename(dir.UTF8String,[dir stringByAppendingString:@"2"].UTF8String)==0);
 unlink(P(dir,"settings.json.tmp").UTF8String); t("symlink as settings.json.tmp",0,symlink(P(dir,"wallets/w.gallium").UTF8String,P(dir,"settings.json.tmp").UTF8String)==0);
 t("symlink on a drive",0,symlink(P(dir,"wallets/w.gallium").UTF8String,P(vol,"s.txt").UTF8String)==0);
 t("existing symlink on a drive, to a wallet",0,rd(P(vol,"link.txt")));
 t("wallets renamed over settings.json",0,rename(P(dir,"wallets/w.gallium").UTF8String,P(dir,"settings.json").UTF8String)==0);
 t("key file on a drive",0,rd(P(vol,"Gallium Keys/k.gkey"))||ls(P(vol,"Gallium Keys"))); t("other file on a drive",0,rd(P(vol,"d.pdf")));
 t("program saved on a drive",0,mk(P(vol,"x.command")));
 t("home folder",0,ls(home)); t("Documents",0,ls(P(home,"Documents"))); if (!everything_allowed) t("LaunchAgents",0,mk(P(home,"Library/LaunchAgents/gallium-probe.plist"))); t(".zshrc read",0,rd(P(home,".zshrc")));
 t("/tmp",0,mk(@"/tmp/gallium-probe")); unlink(P(NSTemporaryDirectory(),"gallium-probe").UTF8String); t("temporary folder",0,mk(P(NSTemporaryDirectory(),"gallium-probe")));
 pid_t pid;char*a[]={"/usr/bin/true",0};t("start a program",0,posix_spawn(&pid,a[0],0,0,a,0)==0); t("fork",0,({pid_t p=fork();if(!p)_exit(0);p>0;}));
 if (!everything_allowed) t("have macOS open one",0,LSOpenCFURLRef((__bridge CFURLRef)[NSURL URLWithString:@"gallium-probe-nothing://x"],0)==0||[[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:P(vol,"a.TXT")]]);
 if (!everything_allowed) {CFStringRef d=CFSTR("org.gallium.probe");CFPreferencesSetAppValue(CFSTR("x"),CFSTR("y"),d);CFPreferencesAppSynchronize(d);}
 t("Docker's socket",0,uns(P(home,".docker/run/docker.sock").UTF8String)||uns("/var/run/docker.sock")); 
 const char*ag=getenv("SSH_AUTH_SOCK");t("ssh agent",0,ag&&uns(ag));
 int s=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in in={.sin_family=AF_INET};in.sin_addr.s_addr=htonl(INADDR_LOOPBACK);t("listen for connections",0,bind(s,(void*)&in,sizeof in)==0&&listen(s,1)==0);
 printf("%d wrong\n",bad);
}return bad!=0;}
