/* Split fork entry and anonymous first write while parent retains old frames. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
enum { PAGE=4096, N=128, METRICS=4, WARM=3 };
static const size_t lengths[]={PAGE,256*PAGE,4096*PAGE};
static uint64_t rows[3][2][METRICS][N];
struct child_result { uint64_t entry,start,first,complete,cpu; int birth_cpu; };
struct split { uint64_t fork_wall, fork_cpu, delay_to_entry, sweep_wall, sweep_cpu, start, end; unsigned pid; int birth_cpu; };
static struct split splits[3][2][N];
static void check(int good,const char *what) { if(!good) { perror(what); _Exit(3); } }
static uint64_t now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static uint64_t cpu_now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_THREAD_CPUTIME_ID,&t)==0,"thread clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int io(int fd,void *buf,size_t n,int out) {
    unsigned char *p=buf;
    while(n) {
        ssize_t got=out?write(fd,p,n):read(fd,p,n);
        if(got<0 && errno==EINTR) continue;
        if (got <= 0) return 0;
        n-=(size_t)got; p+=got;
    }
    return 1;
}
static void pin_sweep_cpu(void) {
    cpu_set_t fixed, actual;
    CPU_ZERO(&fixed); CPU_SET(1,&fixed); CPU_ZERO(&actual);
    check(sched_setaffinity(0,sizeof(fixed),&fixed)==0,"fix child sweep placement");
    const int mask_rc=sched_getaffinity(0,sizeof(actual),&actual);
    const int cpu=sched_getcpu();
    if(mask_rc!=0 || !CPU_EQUAL(&fixed,&actual) || cpu!=1) {
        fprintf(stderr,"cow-fork: invalid initial affinity mask_rc=%d bit1=%d count=%d cpu=%d\n",
                mask_rc,CPU_ISSET(1,&actual),CPU_COUNT(&actual),cpu);
        fflush(stderr);
        _Exit(3);
    }
}
static void check_child_span(int birth, uint64_t cpu_start, uint64_t cpu_end) {
    const int cpu=sched_getcpu();
    if(cpu_end>=cpu_start && cpu==1) return;
    unsigned raw_cpu=UINT32_MAX;
    const long raw_rc=syscall(SYS_getcpu,&raw_cpu,NULL,NULL);
    fprintf(stderr,"cow-fork: invalid sweep CPU birth=%d libc=%d raw_rc=%ld raw_cpu=%u"
            " thread_before=%" PRIu64 " thread_after=%" PRIu64 "\n",
            birth,cpu,raw_rc,raw_cpu,cpu_start,cpu_end);
    fflush(stderr);
    _Exit(3);
}
static uint8_t marker(size_t i) { return (uint8_t)(1+(i/4096)%251); }
static void one(FILE *out,unsigned size,unsigned resident,int slot) {
    int pipefd[2];
    check(pipe2(pipefd,O_CLOEXEC)==0,"make per-child pipe");
    const size_t len=lengths[size];
    volatile uint8_t *p=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    check((void *)p!=MAP_FAILED,"mmap");
    if(resident) for(size_t i=0;i<len;i+=PAGE) p[i]=marker(i);
    uint64_t cpu_begin=cpu_now();
    uint64_t start=now();
    pid_t pid=fork();
    if(pid==0) {
        struct child_result s={.entry=now()};
        check(close(pipefd[0])==0,"drop child read end");
        s.birth_cpu=sched_getcpu();
        check(s.birth_cpu>=0,"child birth CPU");
        // Initial CPU is an observation, not proof of a one-CPU mask.
        // Pin even if the scheduler happened to start us on the target CPU.
        pin_sweep_cpu();
        uint64_t child_cpu=cpu_now();
        s.start=now();
        p[0]=UINT8_C(0xfe);
        s.first=now();
        for(size_t i=PAGE;i<len;i+=PAGE) p[i]=UINT8_C(0xfe);
        s.complete=now();
        uint64_t cpu_end=cpu_now();
        check_child_span(s.birth_cpu,child_cpu,cpu_end);
        s.cpu=cpu_end-child_cpu;
        for(size_t i=0;i<len;i+=PAGE) check(p[i]==UINT8_C(0xfe),"child own data");
        check(io(pipefd[1],&s,sizeof(s),1),"send child receipt");
        _Exit(0);
    }
    uint64_t returned=now();
    uint64_t cpu_returned=cpu_now();
    check(pid>0 && cpu_returned>=cpu_begin,"fork");
    check(close(pipefd[1])==0,"drop parent write end");
    struct child_result s;
    int got=io(pipefd[0],&s,sizeof(s),0);
    int status=-1;
    pid_t waited=waitpid(pid,&status,0);
    if(!got || waited!=pid || status!=0) {
        fprintf(out,"cow-fork: child-fail size=%u resident=%u slot=%d pid=%d received=%d waited=%d status=%d\n",
                size,resident,slot,(int)pid,got,(int)waited,status);
        fflush(out); fsync(fileno(out));
        _Exit(4);
    }
    check(close(pipefd[0])==0,"drop parent read end");
    check(returned>=start && s.entry>=start && s.start>=s.entry && s.first>=s.start && s.complete>=s.first,"phase order");
    for(size_t i=0;i<len;i+=PAGE) check(p[i]==(resident?marker(i):0),"parent kept original bytes");
    check(munmap((void *)p,len)==0,"munmap");
    if(slot>=0) {
        rows[size][resident][0][slot]=returned-start;
        rows[size][resident][1][slot]=s.entry-start;
        rows[size][resident][2][slot]=s.first-s.start;
        rows[size][resident][3][slot]=s.complete-s.start;
        splits[size][resident][slot]=(struct split){
            returned-start,cpu_returned-cpu_begin,s.entry-start,s.complete-s.start,s.cpu,s.start,s.complete,(unsigned)pid,s.birth_cpu
        };
    }
}
static int cmp(const void *a,const void *b) {
    const uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}
int main(int argc,char **argv) {
    const int linux_side=argc==2 && !strcmp(argv[1],"linux");
    check(linux_side || argc==1,"usage");
    FILE *out=linux_side?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    check(out!=NULL,"result");
    cpu_set_t set;
    CPU_ZERO(&set); CPU_SET(1,&set);
    check(sched_setaffinity(0,sizeof(set),&set)==0 && sched_getcpu()==1,"pinned cpu");
    for(int j=-WARM;j<N;++j)
        for(unsigned k=0;k<6;++k) {
            unsigned v=(k+(unsigned)(j+WARM))%6;
            one(out,v/2,v%2,j);
        }
    check(sched_getcpu()==1,"finish fixture on target CPU");
    fputs("cow-fork: begin v=4 n=128 cpu=1\n",out);
    for(unsigned s=0;s<3;++s) for(unsigned r=0;r<2;++r) for(unsigned m=0;m<METRICS;++m) {
        uint64_t *v=rows[s][r][m];
        qsort(v,N,sizeof(*v),cmp);
        fprintf(out,"cow-fork: bytes=%zu resident=%u metric=%u p50=%" PRIu64 " p99=%" PRIu64
            " max=%" PRIu64 "\n",lengths[s],r,m,v[N/2-1],v[(N*99+99)/100-1],v[N-1]);
    }
    for(unsigned s=0;s<3;++s) for(unsigned r=0;r<2;++r) for(unsigned i=0;i<N;++i) {
        const struct split *p=&splits[s][r][i];
        fprintf(out,"cow-phase: bytes=%zu resident=%u idx=%u fork_wall=%" PRIu64
            " fork_cpu=%" PRIu64 " child_entry=%" PRIu64 " sweep_wall=%" PRIu64 " sweep_cpu=%" PRIu64
            " start=%" PRIu64 " end=%" PRIu64 " pid=%u birth_cpu=%d\n",
            lengths[s],r,i,p->fork_wall,p->fork_cpu,p->delay_to_entry,p->sweep_wall,p->sweep_cpu,p->start,p->end,p->pid,p->birth_cpu);
    }
    fputs("cow-fork: end cases=24\n",out);
    check(fflush(out)==0,"flush");
    if(!linux_side) check(fsync(fileno(out))==0 && fclose(out)==0,"persist");
    return 0;
}
