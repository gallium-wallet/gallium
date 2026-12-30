// listen SECONDS, in a virtual machine: counts the keys a listening program
// gets (it keeps none), and says each second whether secure keyboard entry
// is on. With a password typed on the signer meanwhile the count stays 0;
// typed in the app it does not. Needs Input Monitoring or Accessibility.
// clang -framework ApplicationServices -framework Carbon listen.c -o listen
#include <ApplicationServices/ApplicationServices.h>
#include <Carbon/Carbon.h>
static int n;static CGEventRef cb(CGEventTapProxy p,CGEventType t,CGEventRef e,void*r){if(t==kCGEventKeyDown)n++;return e;}
int main(int c,char**v){int s=atoi(v[1]);CFMachPortRef t=CGEventTapCreate(kCGSessionEventTap,kCGHeadInsertEventTap,kCGEventTapOptionListenOnly,CGEventMaskBit(kCGEventKeyDown),cb,0);if(!t){puts("no tap allowed");return 1;}
CFRunLoopAddSource(CFRunLoopGetCurrent(),CFMachPortCreateRunLoopSource(0,t,0),kCFRunLoopCommonModes);printf("secure entry each second: ");for(int i=0;i<s;i++){CFRunLoopRunInMode(kCFRunLoopDefaultMode,1,0);printf("%d",IsSecureEventInputEnabled());fflush(stdout);}printf("\n  keys counted: %d\n",n);}
