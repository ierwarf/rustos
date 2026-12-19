/* Terminal copyout and same-provider poll scan cost, no provider IPC. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { N=1024, WARM=32, ENTRIES=512 };
static uint64_t times[N];
static void check(int ok, const char *stage) {
    if(!ok) { fprintf(stderr,"poll-local: FAIL stage=%s errno=%d\n",stage,errno); _Exit(2); }
}
static uint64_t ns(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}
static void control(FILE *out,int readfd) {
    long page=sysconf(_SC_PAGESIZE);
    check(page>0,"page size");
    struct pollfd *p=mmap(NULL,(size_t)page,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    check(p!=MAP_FAILED,"control map");
    *p=(struct pollfd){.fd=readfd,.events=POLLIN};
    check(mprotect(p,(size_t)page,PROT_READ)==0,"control readonly");
    errno=0;
    long ret=syscall(SYS_poll,p,1ul,0);
    int error=errno;
    fprintf(out,"poll-local: readonly rc=%ld errno=%d\n",ret,error);
    check(munmap(p,(size_t)page)==0,"control unmap");
}
static void test(FILE *out,int fd,unsigned count,int ready,int dirty,const int *spread) {
    struct pollfd rows[ENTRIES];
    const short want=ready?POLLIN:0;
    for(int i=-WARM;i<N;++i) {
        for(unsigned j=0;j<count;++j)
            rows[j]=(struct pollfd){.fd=spread?spread[j%32]:fd,.events=POLLIN,.revents=dirty?POLLOUT:want};
        uint64_t before=ns();
        long r=syscall(SYS_poll,rows,(unsigned long)count,0);
        uint64_t after=ns();
        check(r==(ready?(long)count:0) && after>=before,"scan result");
        for(unsigned j=0;j<count;++j)
            check(rows[j].fd==(spread?spread[j%32]:fd) && rows[j].events==POLLIN && rows[j].revents==want,"copyout");
        if(i>=0) times[i]=after-before;
    }
    qsort(times,N,sizeof(times[0]),cmp);
    fprintf(out,"poll-local: case shape=%s entries=%u ready=%d dirty=%d n=%d p50=%" PRIu64
        " p99=%" PRIu64 " max=%" PRIu64 "\n",spread?"spread":"one",count,ready,dirty,N,times[(N*50+99)/100-1],
        times[(N*99+99)/100-1],times[N-1]);
}
int main(int argc,char **argv) {
    int on_linux=argc==2 && strcmp(argv[1],"linux")==0;
    check(argc==1 || on_linux,"mode");
    FILE *f=on_linux?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    check(f!=NULL,"open result");
    int p[2];
    check(pipe2(p,O_CLOEXEC|O_NONBLOCK)==0,"pipe");
    fputs("poll-local: begin v=2\n",f);
    control(f,p[0]);
    for(int ready=0;ready<2;++ready) {
        if(ready) check(write(p[1],"x",1)==1,"publish pipe readiness");
        for(unsigned n=1;n<=512;n=(n==1?32:n*16))
            for(int dirty=0;dirty<2;++dirty) test(f,p[0],n,ready,dirty,NULL);
    }
    check(close(p[0])==0 && close(p[1])==0,"pipe close");
    int read_ends[32], write_ends[32];
    for(int j=0;j<32;++j) {
        int ends[2];
        check(pipe2(ends,O_CLOEXEC|O_NONBLOCK)==0,"spread pipe");
        read_ends[j]=ends[0]; write_ends[j]=ends[1];
    }
    for(int ready=0;ready<2;++ready) {
        if(ready) for(int j=0;j<32;++j) check(write(write_ends[j],"x",1)==1,"spread ready");
        for(int dirty=0;dirty<2;++dirty) test(f,0,512,ready,dirty,read_ends);
    }
    for(int j=0;j<32;++j)
        check(close(read_ends[j])==0&&close(write_ends[j])==0,"spread pipe close");
    fputs("poll-local: end cases=16\n",f);
    check(fflush(f)==0,"flush result");
    if(!on_linux) { check(fsync(fileno(f))==0,"sync result"); check(fclose(f)==0,"close result"); }
    return 0;
}
