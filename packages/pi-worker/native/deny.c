/* Linux Pi denial launcher. Unprivileged Landlock + seccomp.
 * Historical M07 entrances retain their bounded lifetime; production must opt
 * into service lifetime explicitly. The parent permits exactly the trusted
 * initial Node exec, then denies exec. No Pi code runs before the child's
 * irreversible restrictions are installed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if !defined(__aarch64__)
#error M07 qualification is Linux aarch64 only
#endif
static void fail(const char *s) { perror(s); _exit(125); }
#define LIFETIME_ENV "CLIMAX_PI_LAUNCHER_MODE"
struct lifetime_policy {
    int timeout_seconds;
    const char *mode;
    int qualification;
};
static struct lifetime_policy lifetime_policy(void) {
    const char *mode=getenv(LIFETIME_ENV);
    if(mode==NULL)return (struct lifetime_policy){600,"historical",0};
    if(!strcmp(mode,"production"))return (struct lifetime_policy){0,"production",0};
    static const char prefix[]="qualification:";
    if(!strncmp(mode,prefix,sizeof(prefix)-1)) {
        const char *value=mode+sizeof(prefix)-1;char *end=NULL;errno=0;
        long seconds=strtol(value,&end,10);
        if(errno==0&&end!=value&&*end=='\0'&&seconds>=1&&seconds<=86400)
            return (struct lifetime_policy){(int)seconds,"qualification",1};
    }
    errno=EINVAL;fail("lifetime mode");
    return (struct lifetime_policy){0};
}
static volatile sig_atomic_t shutdown_signal=0;
static void request_shutdown(int sig) { shutdown_signal=sig; }
static void allow_path(int rules, const char *path, uint64_t rights) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) fail("landlock path");
    struct landlock_path_beneath_attr a = {.allowed_access=rights,.parent_fd=fd};
    if (syscall(SYS_landlock_add_rule,rules,LANDLOCK_RULE_PATH_BENEATH,&a,0)) fail("landlock rule");
    close(fd);
}
static void restrict_files(const char *node, const char *release) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3) { errno=ENOTSUP; fail("landlock ABI >=3 required"); }
    struct landlock_ruleset_attr a = {.handled_access_fs=(1ULL<<15)-1};
    int fd = syscall(SYS_landlock_create_ruleset,&a,sizeof(a),0);
    if(fd<0) fail("landlock create");
    allow_path(fd,node,LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_EXECUTE);
    allow_path(fd,release,LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_READ_DIR);
    allow_path(fd,"/usr/lib/aarch64-linux-gnu",LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_READ_DIR|LANDLOCK_ACCESS_FS_EXECUTE);
    allow_path(fd,"/etc/ld.so.cache",LANDLOCK_ACCESS_FS_READ_FILE);
    allow_path(fd,"/dev/urandom",LANDLOCK_ACCESS_FS_READ_FILE);
    if(syscall(SYS_landlock_restrict_self,fd,0)) fail("landlock restrict");
    close(fd);
}
#define LOAD_NR BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr))
#define RET(v) BPF_STMT(BPF_RET|BPF_K,(v))
#define DENY(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,1), RET(SECCOMP_RET_ERRNO|EPERM)
static int restrict_syscalls(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_AARCH64,1,0),RET(SECCOMP_RET_KILL_PROCESS),
        LOAD_NR,
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_execve,0,1),RET(SECCOMP_RET_USER_NOTIF),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_execveat,0,1),RET(SECCOMP_RET_USER_NOTIF),
        /* V8/libuv threads are required runtime machinery; no process clone. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),RET(SECCOMP_RET_ERRNO|ENOSYS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,CLONE_THREAD,1,0),RET(SECCOMP_RET_ERRNO|EPERM),
        LOAD_NR,
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_tgkill,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(unsigned)getpid(),1,0),RET(SECCOMP_RET_ERRNO|EPERM),
        LOAD_NR,
        DENY(socket), DENY(socketpair), DENY(connect), DENY(bind), DENY(listen),
        DENY(accept), DENY(accept4), DENY(ptrace), DENY(process_vm_readv), DENY(process_vm_writev),
        DENY(mount), DENY(umount2), DENY(unshare), DENY(setns), DENY(bpf), DENY(perf_event_open),
        DENY(io_uring_setup), DENY(open_by_handle_at), DENY(name_to_handle_at),
        DENY(pidfd_getfd), DENY(keyctl), DENY(add_key), DENY(request_key),
#ifdef SYS_fchmodat2
        DENY(fchmodat2),
#endif
        DENY(fchmod), DENY(fchmodat), DENY(fchown), DENY(fchownat), DENY(utimensat),
        DENY(setxattr), DENY(lsetxattr), DENY(fsetxattr), DENY(removexattr), DENY(lremovexattr), DENY(fremovexattr),
        DENY(kill), DENY(tkill), DENY(pidfd_send_signal), DENY(reboot), DENY(swapon), DENY(swapoff),
        RET(SECCOMP_RET_ALLOW)
    };
    struct sock_fprog p = {.len=sizeof(f)/sizeof(f[0]),.filter=f};
    int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&p);
    if(fd<0) fail("seccomp notification required");
    return fd;
}
static void send_fd(int sock,int fd) {
    char control[CMSG_SPACE(sizeof(int))]={0},byte=0;
    struct iovec i={.iov_base=&byte,.iov_len=1};
    struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    if(sendmsg(sock,&m,0)!=1) fail("send filter");
}
static int receive_fd(int sock) {
    char control[CMSG_SPACE(sizeof(int))]={0},byte;
    struct iovec i={.iov_base=&byte,.iov_len=1};
    struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    if(recvmsg(sock,&m,MSG_CMSG_CLOEXEC)!=1) return -1;
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);int fd=-1;
    if(!c||c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||m.msg_flags&MSG_CTRUNC) return -1;
    memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}
int main(int argc,char **argv) {
    if(argc<4||geteuid()==0||getuid()!=geteuid()||argv[1][0]!='/'||argv[2][0]!='/')return 125;
    struct stat s;if(stat(argv[2],&s)||!S_ISDIR(s.st_mode)||s.st_uid!=geteuid()||(s.st_mode&0077))return 125;
    struct stat input,output,errors;
    if(fstat(0,&input)||fstat(1,&output)||fstat(2,&errors)||!S_ISFIFO(input.st_mode)||!S_ISFIFO(output.st_mode)||!(S_ISFIFO(errors.st_mode)||S_ISREG(errors.st_mode)))return 125;
    struct lifetime_policy lifetime=lifetime_policy();
    if(unsetenv(LIFETIME_ENV))fail("lifetime environment");
    if(syscall(SYS_close_range,3,~0U,0))fail("close inherited descriptors");
    int sockets[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,sockets))fail("bootstrap socketpair");
    pid_t child=fork();if(child<0)fail("launcher fork");
    if(child==0) {
        close(sockets[0]);
        if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()==1)fail("parent lifetime");
        struct rlimit files={128,128},core={0,0},cpu={300,301},file_size={1048576,1048576};
        if(setrlimit(RLIMIT_NOFILE,&files)||setrlimit(RLIMIT_CORE,&core)||setrlimit(RLIMIT_CPU,&cpu)||setrlimit(RLIMIT_FSIZE,&file_size))fail("limits");
        if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))fail("no_new_privs");
        restrict_files(argv[1],argv[2]);
        int filter=restrict_syscalls();send_fd(sockets[1],filter);close(filter);close(sockets[1]);
        /* argv after RELEASE contains explicit Node arguments; no shell expansion. */
        argv[2]=argv[1];execv(argv[1],&argv[2]);fail("initial Node exec");
    }
    close(sockets[1]);
    struct pollfd setup={.fd=sockets[0],.events=POLLIN};
    int filter=poll(&setup,1,3000)>0?receive_fd(sockets[0]):-1;close(sockets[0]);
    if(filter<0){kill(child,SIGKILL);waitpid(child,NULL,0);return 125;}
    struct sigaction action={0};action.sa_handler=request_shutdown;sigemptyset(&action.sa_mask);
    if(sigaction(SIGTERM,&action,NULL)||sigaction(SIGINT,&action,NULL))fail("signal handlers");
    int status=0,executions=0,denied=0;
    time_t end=lifetime.timeout_seconds?time(NULL)+lifetime.timeout_seconds:0;
    const char *exit_reason="natural_exit";
    for(;;) {
        pid_t waited=waitpid(child,&status,WNOHANG);
        if(waited<0)fail("child wait");
        if(waited==child){if(WIFSIGNALED(status))exit_reason="unexpected_signal";break;}
        if(shutdown_signal){
            exit_reason="parent_shutdown";
            if(kill(child,SIGKILL)&&errno!=ESRCH)fail("shutdown child");
            while(waitpid(child,&status,0)<0){if(errno!=EINTR)fail("shutdown wait");}
            break;
        }
        if(lifetime.timeout_seconds&&time(NULL)>end){
            exit_reason=lifetime.qualification?"qualification_timeout":"historical_timeout";
            if(kill(child,SIGKILL)&&errno!=ESRCH)fail("timeout child");
            while(waitpid(child,&status,0)<0){if(errno!=EINTR)fail("timeout wait");}
            break;
        }
        struct pollfd p={.fd=filter,.events=POLLIN};if(poll(&p,1,100)<1)continue;
        struct seccomp_notif n={0};struct seccomp_notif_resp r={0};
        if(ioctl(filter,SECCOMP_IOCTL_NOTIF_RECV,&n)){if(errno==EINTR||errno==ENOENT)continue;fail("filter receive");}
        r.id=n.id;
        if(executions==0&&n.pid==(unsigned)child&&n.data.nr==SYS_execve){r.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE;executions++;}
        else {r.error=-EPERM;denied++;}
        if(ioctl(filter,SECCOMP_IOCTL_NOTIF_SEND,&r)&&errno!=ENOENT)fail("filter reply");
    }
    close(filter);
    int child_exit=WIFEXITED(status)?WEXITSTATUS(status):-1;
    int child_signal=WIFSIGNALED(status)?WTERMSIG(status):0;
    fprintf(stderr,"M07_OS initial_exec=%d denied_exec=%d child_reaped=1 launcher_mode=%s timeout_seconds=%d exit_reason=%s child_exit=%d child_signal=%d\n",
            executions,denied,lifetime.mode,lifetime.timeout_seconds,exit_reason,child_exit,child_signal);
    if(shutdown_signal)return 128+shutdown_signal;
    return WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);
}
