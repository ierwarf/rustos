/* Fork, fork+exec, and the distinct pre-exec to app-entry span. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { N=128, WARM=4, METRICS=4 };
static uint64_t values[2][METRICS][N];
static uint64_t first_exec, first_exec_span, exec_span[N];
struct receipt { uint64_t token, childtime, exec_start; };
static void req(bool ok,const char *description) {
    if (!ok) { fprintf(stderr,"launch-probe: FAIL %s errno=%d\n",description,errno); _Exit(2); }
}
static uint64_t now(void) {
    struct timespec t;
    req(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"monotonic");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static void exact(int fd,const void *ptr,size_t len) {
    const char *p=ptr;
    while (len) {
        ssize_t n=write(fd,p,len);
        if(n<0 && errno==EINTR) continue;
        req(n>0,"write");
        p+=n; len-=(size_t)n;
    }
}
static void child(int fd,uint64_t token,uint64_t exec_start) {
    struct receipt r={.token=token,.childtime=now(),.exec_start=exec_start};
    exact(fd,&r,sizeof(r));
    _exit(0);
}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}
static void launch(const char *p,bool do_exec,int slot) {
    int fd[2];
    req(pipe2(fd,O_CLOEXEC)==0,"pipe2");
    req(fcntl(fd[1],F_SETFD,0)==0,"inherited result writer");
    uint64_t token=UINT64_C(0x1a0c000000000000) | ((uint64_t)(slot+WARM)<<1) | do_exec;
    char rfd[32], seq[32], mark[21]={0};
    req(snprintf(rfd,sizeof(rfd),"%d",fd[1])>0 &&
        snprintf(seq,sizeof(seq),"%" PRIu64,token)>0,"format token");
    char *const args[]={(char *)p,"child",rfd,seq,mark,NULL};
    char *const env[]={NULL};
    uint64_t start=now();
    pid_t pid=fork();
    if(pid==0) {
        req(close(fd[0])==0,"child close read end");
        if(do_exec) {
            uint64_t t=now();
            // A bounded, fixed-size user-space encode precedes the exec syscall.
            for(int i=19;i>=0;--i) { mark[i]=(char)('0'+t%10); t/=10; }
            execve(p,args,env);
            req(false,"execve staged self");
        }
        child(fd[1],token,0);
    }
    uint64_t fork_return=now();
    req(pid>0,"fork");
    req(close(fd[1])==0,"parent close write end");
    struct receipt r={0};
    size_t filled=0;
    while (filled<sizeof(r)) {
        ssize_t got=read(fd[0],(char *)&r+filled,sizeof(r)-filled);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) break;
        filled+=(size_t)got;
    }
    uint64_t seen=now();
    req(close(fd[0])==0,"parent close read end");
    int status=0;
    pid_t got;
    while ((got=waitpid(pid,&status,0))<0 && errno==EINTR) {}
    uint64_t reaped=now();
    req(got==pid && status==0,"reap exact child exit");
    req(filled==sizeof(r) && r.token==token && r.childtime>=start &&
        seen>=r.childtime && reaped>=seen && fork_return>=start,"exact child receipt and timing");
    if(do_exec) {
        req(start<=r.exec_start && r.exec_start<r.childtime,"exact pre-exec stamp");
        if(slot==-WARM) {
            first_exec=r.childtime-start;
            first_exec_span=r.childtime-r.exec_start;
        }
        if(slot>=0) exec_span[slot]=r.childtime-r.exec_start;
    } else {
        req(r.exec_start==0,"fork-only receipt has no exec stamp");
    }
    if(slot>=0) {
        values[do_exec][0][slot]=fork_return-start;
        values[do_exec][1][slot]=r.childtime-start;
        values[do_exec][2][slot]=seen-r.childtime;
        values[do_exec][3][slot]=reaped-start;
    }
}
int main(int argc,char **argv) {
    if(argc==5 && strcmp(argv[1],"child")==0)
        child(atoi(argv[2]),strtoull(argv[3],NULL,10),strtoull(argv[4],NULL,10));
    bool on_linux=argc==2 && strcmp(argv[1],"linux")==0;
    req(argc==1 || on_linux,"argv");
    FILE *out=on_linux?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    req(out!=NULL,"open result");
#ifdef LAUNCH_ON_FAT
    char self[]="/partitions/C/apps/perfmore/rust-launch.XXXXXX";
    const char *filesystem="fat";
#else
    char self[]="/tmp/rust-launch.XXXXXX";
    const char *filesystem="tmpfs";
#endif
    int src=open(argv[0],O_RDONLY|O_CLOEXEC);
    int dst=mkstemp(self);
    req(src>=0 && dst>=0,"open executable fixtures");
    char buf[32768];
    uint64_t bytes=0;
    for(;;) {
        ssize_t n=read(src,buf,sizeof(buf));
        if(n<0 && errno==EINTR) continue;
        req(n>=0,"read self");
        if(n==0) break;
        exact(dst,buf,(size_t)n);
        bytes+=(uint64_t)n;
    }
    req(bytes>0,"copied executable bytes");
#ifndef LAUNCH_ON_FAT
    req(fchmod(dst,0700)==0,"set executable mode");
#endif
    req(close(src)==0 && close(dst)==0,"close writable image before exec");
    for(int i=-WARM;i<N;++i) {
        launch(self,i%2!=0,i);
        launch(self,i%2==0,i);
    }
    req(unlink(self)==0,"remove private image");
    fprintf(out,"launch-probe: begin v=2 fs=%s n=%d warm=%d bytes=%" PRIu64 " first_exec_ns=%" PRIu64 " first_exec_span_ns=%" PRIu64 "\n",filesystem,N,WARM,bytes,first_exec,first_exec_span);
    const char *metrics[]={"fork-return","child-entry","receipt","reaped"};
    for(unsigned mode=0;mode<2;++mode) for(unsigned m=0;m<METRICS;++m) {
        uint64_t *a=values[mode][m];
        qsort(a,N,sizeof(*a),cmp);
        fprintf(out,"launch-probe: case mode=%s metric=%s p50=%" PRIu64 " p95=%" PRIu64 " p99=%" PRIu64
                " max=%" PRIu64 "\n",mode?"exec":"fork",metrics[m],
                a[(N*50+99)/100-1],a[(N*95+99)/100-1],a[(N*99+99)/100-1],a[N-1]);
    }
    qsort(exec_span,N,sizeof(*exec_span),cmp);
    fprintf(out,"launch-probe: case mode=exec metric=exec-span p50=%" PRIu64
            " p95=%" PRIu64 " p99=%" PRIu64 " max=%" PRIu64 "\n",
            exec_span[(N*50+99)/100-1],exec_span[(N*95+99)/100-1],
            exec_span[(N*99+99)/100-1],exec_span[N-1]);
    fputs("launch-probe: end samples=256\n",out);
    req(fflush(out)==0,"flush result");
    if(!on_linux) { req(fsync(fileno(out))==0,"sync result"); req(fclose(out)==0,"close result"); }
    return 0;
}
