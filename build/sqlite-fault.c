/* Development child-process fault probe only. Never linked into Climax.
 * Interposes an actual SQLite database sync only after an explicit test marker.
 * All affected FDs must resolve below that child test's synthetic directory.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int targeted(int fd) {
    const char *root=getenv("CLIMAX_FAULT_DIRECTORY"), *arm=getenv("CLIMAX_FAULT_ARM");
    if (!root || !arm || access(arm,F_OK)) return 0;
    char link[64],path[4096]; snprintf(link,sizeof(link),"/proc/self/fd/%d",fd);
    ssize_t n=readlink(link,path,sizeof(path)-1); if(n<0) return 0; path[n]=0;
    size_t size=strlen(root);
    /* Explicit bounded-store floor mode: exactly the fixture's pending floor
     * and its directory sync. Never a prefix match on another user's file. */
    const char *target=getenv("CLIMAX_SYNC_TARGET");
    if(target && !strcmp(target,"floor"))
        return !strcmp(path,root) ||
            (!strncmp(path,root,size) && !strcmp(path+size,"/broker-floor.pending"));
    return !strncmp(path,root,size) && !strncmp(path+size,"/broker.sqlite3",15);
}
static int sync_fault(int fd,const char *symbol) {
    int (*real_sync)(int)=dlsym(RTLD_NEXT,symbol);
    if(!targeted(fd)) return real_sync(fd);
    static int count=0;
    const char *index=getenv("CLIMAX_SYNC_INDEX");
    if (++count != (index ? atoi(index) : 1)) return real_sync(fd);
    const char *mode=getenv("CLIMAX_IO_MODE"), *root=getenv("CLIMAX_FAULT_DIRECTORY");
    char hit[4096]; snprintf(hit,sizeof(hit),"%s/fault-hit",root);
    int out=open(hit,O_CREAT|O_WRONLY|O_APPEND,0600); if(out>=0) { (void)write(out,symbol,strlen(symbol)); close(out); }
    if(!strcmp(mode,"eio")) { errno=EIO; return -1; }
    if(!strcmp(mode,"crash_before_sync")) _exit(87);
    int result=real_sync(fd);
    if(!strcmp(mode,"crash_after_sync")) _exit(87);
    return result;
}
int fsync(int fd) { return sync_fault(fd,"fsync"); }
int fdatasync(int fd) { return sync_fault(fd,"fdatasync"); }
