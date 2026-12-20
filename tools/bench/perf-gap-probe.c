/* Same ELF on RustOS and Linux. Time only the indicated operation, not fixtures. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#ifdef GAP_NET_ONLY
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#define ROOT "/partitions/C/apps/perfmore"
#define PG 4096UL
#define MAX 512
static FILE *out;
static uint64_t times[MAX];
static volatile unsigned char random_sink;
static uint64_t ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static int cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static void finish(const char *tag, int n, int err) {
    if (err) fprintf(out, "gap: %s error=%d after=%d\n", tag, err, n);
    else {
        qsort(times, n, sizeof(*times), cmp);
        fprintf(out, "gap: %s n=%d p50=%" PRIu64 " p95=%" PRIu64 " p99=%" PRIu64
            " max=%" PRIu64 " ns\n", tag,n,times[n/2],times[n*95/100],times[n*99/100],times[n-1]);
    }
    fflush(out);
}
#define FAIL(tag) do { int e=errno; finish(tag,0,e?e:EIO); return; } while (0)
#define SAMPLE(tag, n, expr, ok) do { \
    int i, err=0; for(i=-16;i<(n);i++) { \
        errno=0; uint64_t a=ns(); long r=(expr); uint64_t t=ns()-a; \
        if (!(ok)) {err=errno?errno:EPROTO; break;} if(i>=0)times[i]=t; \
    } finish((tag),i<0?0:i,err); \
} while (0)
__attribute__((unused)) static void random_sizes(void) {
    unsigned char b[65536];
    memset(b,0,sizeof b);
    for(size_t n=32;n<=sizeof b;n=(n==32?4096:n*4)){
        char tag[96]; snprintf(tag,sizeof tag,"random_%zu",n);
        SAMPLE(tag, MAX, syscall(SYS_getrandom,b,n,0), r==(long)n);
        random_sink ^= b[n-1];
    }
}
static void memory(size_t n) {
    unsigned char *p=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    char tag[80];
    snprintf(tag,sizeof tag,"memory_setup_%zuK",n/1024);
    if(p==MAP_FAILED) FAIL(tag);
    unsigned char *vec=malloc(n/PG);
    if(!vec){munmap(p,n); FAIL(tag);}
    int samples=n<=PG?MAX:128;
    for (int what=0;what<3;what++){
        const char *op[]={"mprotect_ro","mincore_resident","discard_resident"};
        snprintf(tag,sizeof tag,"%s_%zuK",op[what],n/1024);
        int i,err=0;
        for(i=-8;i<samples;i++){
            for(size_t j=0;j<n;j+=PG) ((volatile unsigned char*)p)[j]=0xa5;
            if(what==1) memset(vec,0,n/PG);
            errno=0;
            uint64_t a=ns();
            int r=what==0?mprotect(p,n,PROT_READ):what==1?mincore(p,n,vec):madvise(p,n,MADV_DONTNEED);
            uint64_t t=ns()-a;
            if(r){err=errno?errno:EIO;break;}
            if(what==0 && mprotect(p,n,PROT_READ|PROT_WRITE)){err=errno?errno:EIO;break;}
            if(what==1) {
                for(size_t j=0;j<n/PG;j++) if(!(vec[j]&1)){err=EPROTO;break;}
            }
            if(what==2) {
                for(size_t j=0;j<n;j+=PG) if(((volatile unsigned char*)p)[j]){err=EPROTO;break;}
            }
            if(err)break;
            if(i>=0)times[i]=t;
        }
        finish(tag,i<0?0:i,err);
    }
    free(vec); munmap(p,n);
}
struct dent { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; };
/* Validation after each timed directory sweep; count all expected names once. */
static void directory(int parent,const char *base,int count) {
    char dir[60], tag[96], name[60];
    snprintf(dir,sizeof dir,"gap-dir-%d",count);
    snprintf(tag,sizeof tag,"%s_dir_setup_%d",base,count);
    if(mkdirat(parent,dir,0700)&&errno!=EEXIST) FAIL(tag);
    int fd=openat(parent,dir,O_DIRECTORY|O_RDONLY);
    if(fd<0) FAIL(tag);
    int ready=1;
    for(int j=0;j<count;j++){
        snprintf(name,sizeof name,"entry-%03d.bench",j);
        int child=openat(fd,name,O_CREAT|O_RDONLY,0600);
        if(child<0){finish(tag,0,errno);ready=0;break;}
        if(close(child)){finish(tag,0,errno);ready=0;break;}
    }
    if(ready){
      for(int b=0;b<2;b++){
        size_t cap=b?16384:1024;
        snprintf(tag,sizeof tag,"%s_getdents_%d_%zu",base,count,cap);
        int i,err=0, lo=9999,hi=0;
        for(i=-8;i<128;i++){
            if(lseek(fd,0,SEEK_SET)!=0){err=errno?errno:EIO;break;}
            _Alignas(8) unsigned char buf[16384], seen[256]={0};
            int found=0,calls=0; uint64_t total=0;
            for(int c=0;c<=count+2;c++){
                uint64_t a=ns(); long nr=syscall(SYS_getdents64,fd,buf,cap); total+=ns()-a;
                calls++;
                if(nr<0){err=errno?errno:EIO;break;}
                if(!nr)break;
                if((size_t)nr>cap){err=EPROTO;break;}
                for(size_t off=0;off<(size_t)nr;){
                    struct dent *d=(void*)(buf+off);
                    size_t h=offsetof(struct dent,name), left=(size_t)nr-off;
                    if(left<h+1 || d->reclen<h+1 || d->reclen>left ||
                      (d->reclen%8) || !memchr(d->name,0,d->reclen-h)) {err=EPROTO;break;}
                    off+=d->reclen;
                    if(!strcmp(d->name,".")||!strcmp(d->name,".."))continue;
                    int j=-1,consumed=0;
                    if(sscanf(d->name,"entry-%3d.bench%n",&j,&consumed)!=1 || !consumed ||
                       d->name[consumed] || j<0||j>=count||seen[j]){err=EPROTO;break;}
                    seen[j]=1;found++;
                }
                if(err)break;
                if(c==count+2)err=EPROTO;
            }
            if(!err && found!=count)err=EPROTO;
            if(err)break;
            if(i>=0){times[i]=total;if(calls<lo)lo=calls;if(calls>hi)hi=calls;}
        }
        finish(tag,i<0?0:i,err);
        if (!err) fprintf(out,"gap-info: %s calls_min=%d calls_max=%d\n",tag,lo,hi);
      }
    }
    for(int j=0;j<count;j++){
        snprintf(name,sizeof name,"entry-%03d.bench",j); unlinkat(fd,name,0);
    }
    close(fd);unlinkat(parent,dir,AT_REMOVEDIR);
}
static void metadata(const char *path,const char *base) {
    char dir[200],tag[96];
    snprintf(dir,sizeof dir,"%s/gap-fixtures",path);
    snprintf(tag,sizeof tag,"%s_namespace_setup",base);
    if(mkdir(dir,0700)&&errno!=EEXIST) FAIL(tag);
    int p=open(dir,O_DIRECTORY|O_RDONLY);
    if(p<0) FAIL(tag);
    struct stat st;
    snprintf(tag,sizeof tag,"%s_negative_stat_hot",base);
    SAMPLE(tag, MAX, fstatat(p,"absent", &st,0), r==-1 && errno==ENOENT);
    snprintf(tag,sizeof tag,"%s_create_close_unlink",base);
    int i,err=0; unlinkat(p,"left",0); unlinkat(p,"right",0);
    for(i=-8;i<128;i++){
        uint64_t a=ns();
        int f=openat(p,"left",O_CREAT|O_EXCL|O_WRONLY,0600);
        if(f<0 || close(f) || unlinkat(p,"left",0)){err=errno;break;}
        if(i>=0)times[i]=ns()-a;
    }
    finish(tag,i<0?0:i,err);
    int f=openat(p,"left",O_CREAT|O_EXCL|O_WRONLY,0600);
    snprintf(tag,sizeof tag,"%s_rename",base);
    if(f<0 || write(f,"a",1)!=1 || close(f)) finish(tag,0,errno?errno:EIO);
    else {
        for(i=-8,err=0;i<128;i++){
            const char *src=i%2?"right":"left", *dst=i%2?"left":"right";
            uint64_t a=ns(); int r=renameat(p,src,p,dst); uint64_t t=ns()-a;
            if(r || fstatat(p,dst,&st,0) || st.st_size!=1){err=errno?errno:EPROTO;break;}
            if(i>=0)times[i]=t;
        }
        finish(tag,i<0?0:i,err);
    }
    unlinkat(p,"left",0); unlinkat(p,"right",0);
    snprintf(tag,sizeof tag,"%s_inotify_create_delivery",base);
    int ino=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    int wd=ino<0?-1:inotify_add_watch(ino,dir,IN_CREATE);
    if(wd<0)finish(tag,0,errno);
    else {
        for(i=-8,err=0;i<128;i++){
            _Alignas(struct inotify_event) char b[128];
            uint64_t a=ns();
            f=openat(p,"notify",O_CREAT|O_EXCL|O_WRONLY,0600);
            ssize_t r=f<0?-1:read(ino,b,sizeof b);
            uint64_t t=ns()-a;
            struct inotify_event *e=(void*)b;
            if(r<0)err=errno;
            else if (r<(ssize_t)sizeof(*e) || e->len<7 || e->len>(size_t)r-sizeof(*e) ||
                   e->wd!=wd || !(e->mask&IN_CREATE) || memcmp(e->name,"notify",7))err=EPROTO;
            if(f>=0){close(f);unlinkat(p,"notify",0);}
            if(err)break;
            if(i>=0)times[i]=t;
        }
        finish(tag,i<0?0:i,err);
    }
    if(ino>=0)close(ino);
    directory(p,base,16);
    directory(p,base,256);
    close(p);rmdir(dir);
}
/* Scan-heavy path: many equal-prefix LFNs with one warm source/dest pair.
   Setup, existence checks, and byte validation are all outside the timing. */
static void fat_rename_crowded(void) {
    const char *tag="fat_rename_lfn_256";
    const char *names[]={"the-measured-long-name-a.bin","the-measured-long-name-b.bin"};
    char suffix[64];
    if(mkdir(ROOT "/gap-rename-crowded",0700)&&errno!=EEXIST)FAIL(tag);
    int p=open(ROOT "/gap-rename-crowded",O_RDONLY|O_DIRECTORY);
    if(p<0)FAIL(tag);
    int i=0,err=0,built=0;
    for(;built<256;built++){
        snprintf(suffix,sizeof suffix,"unrelated-long-entry-%03d.bin",built);
        int fd=openat(p,suffix,O_CREAT|O_RDONLY,0600);
        if(fd<0 || close(fd)){err=errno;break;}
    }
    unlinkat(p,names[0],0);unlinkat(p,names[1],0);
    if(!err){
        int fd=openat(p,names[0],O_CREAT|O_EXCL|O_WRONLY,0600);
        if(fd<0)err=errno;
        else {
            if(write(fd,"rename-data",11)!=11)err=errno?errno:EIO;
            if(close(fd)&&!err)err=errno;
        }
    }
    if(!err)for(i=-8;i<128;i++){
        int src=i%2!=0,dst=1-src;
        uint64_t a=ns();
        int moved=renameat(p,names[src],p,names[dst]);
        uint64_t elapsed=ns()-a;
        if(moved){err=errno?errno:EIO;break;}
        struct stat check;
        if(fstatat(p,names[src],&check,0)!=-1 || errno!=ENOENT){err=EPROTO;break;}
        int fd=openat(p,names[dst],O_RDONLY);
        if(fd<0){err=errno?errno:EIO;break;}
        char data[11];
        if(read(fd,data,sizeof data)!=sizeof data || memcmp(data,"rename-data",sizeof data))err=EPROTO;
        if(close(fd)&&!err)err=errno;
        if(err)break;
        if(i>=0)times[i]=elapsed;
    }
    finish(tag,i<0?0:i,err);
    unlinkat(p,names[0],0);unlinkat(p,names[1],0);
    for(int j=0;j<built;j++){
        snprintf(suffix,sizeof suffix,"unrelated-long-entry-%03d.bin",j);
        unlinkat(p,suffix,0);
    }
    close(p);
    rmdir(ROOT "/gap-rename-crowded");
}
static void inet_ops(int kind){
    char tag[96];
    const char *base=kind==SOCK_STREAM?"tcp":"udp";
    snprintf(tag,sizeof tag,"%s_socket_close",base);
    SAMPLE(tag,256, ({int f=socket(AF_INET,kind|SOCK_CLOEXEC,0); f<0?-1:close(f);}),r==0);
    /* Measure the two halves again, using a fresh unbound socket each time.
       The percentile of their sum is not the sum of individual percentiles. */
    uint64_t close_times[256];
    int i,err=0;
    for(i=-16;i<256;i++){
        uint64_t a=ns();
        int fd=socket(AF_INET,kind|SOCK_CLOEXEC,0);
        uint64_t b=ns();
        if(fd<0){err=errno?errno:EIO;break;}
        uint64_t c=ns();
        int status=close(fd);
        uint64_t t=ns()-c;
        if(status){err=errno?errno:EIO;break;}
        if(i>=0){times[i]=b-a;close_times[i]=t;}
    }
    snprintf(tag,sizeof tag,"%s_socket",base);
    finish(tag,i<0?0:i,err);
    if(!err)memcpy(times,close_times,sizeof close_times);
    snprintf(tag,sizeof tag,"%s_close_unbound",base);
    finish(tag,i<0?0:i,err);
    snprintf(tag,sizeof tag,"%s_setup",base);
    int f=socket(AF_INET,kind|SOCK_CLOEXEC,0);
    if(f<0)FAIL(tag);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    if(bind(f,(void*)&addr,sizeof addr)){int e=errno;close(f);errno=e;FAIL(tag);}
    int v;socklen_t len;
    snprintf(tag,sizeof tag,"%s_get_rcvbuf",base);
    SAMPLE(tag,MAX, (len=sizeof v,v=0,getsockopt(f,SOL_SOCKET,SO_RCVBUF,&v,&len)), r==0&&len==sizeof v&&v>0);
    snprintf(tag,sizeof tag,"%s_getsockname",base);
    SAMPLE(tag,MAX,(len=sizeof addr, memset(&addr,0,sizeof addr),getsockname(f,(void*)&addr,&len)),
           r==0&&len==sizeof addr&&addr.sin_family==AF_INET&&addr.sin_port&&addr.sin_addr.s_addr==htonl(INADDR_LOOPBACK));
    close(f);
    /* Check that lowering socket() latency does not just make the normal
       endpoint-creation sequence slower. Use a new ephemeral port per call. */
    snprintf(tag,sizeof tag,"%s_socket_%s_close",base,kind==SOCK_STREAM?"listen":"bind");
    SAMPLE(tag,128, ({
        int new_fd=socket(AF_INET,kind|SOCK_CLOEXEC,0);
        struct sockaddr_in new_addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        int status = new_fd<0 ? -1 : bind(new_fd,(void*)&new_addr,sizeof new_addr);
        if (status==0 && kind==SOCK_STREAM)status=listen(new_fd,8);
        if (new_fd>=0) {
            int saved=errno;
            if(close(new_fd)&&status==0)status=-1;
            if(saved)errno=saved;
        }
        status;
    }),r==0);
}
/* Per-call halves of the bind/listen lifecycle, each on a fresh socket. The
   untimed socket()/close() bracket keeps the timed call isolated. */
static void inet_phases(int kind){
    const char *base=kind==SOCK_STREAM?"tcp":"udp";
    uint64_t bind_times[256], listen_times[256], close_times[256];
    int i,err=0;
    for(i=-16;i<256;i++){
        int fd=socket(AF_INET,kind|SOCK_CLOEXEC,0);
        if(fd<0){err=errno?errno:EIO;break;}
        struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        uint64_t a=ns();
        int status=bind(fd,(void*)&addr,sizeof addr);
        uint64_t b=ns();
        uint64_t l=0;
        if(status==0 && kind==SOCK_STREAM){status=listen(fd,8);l=ns();}
        uint64_t c=ns();
        int closed=close(fd);
        uint64_t d=ns();
        if(status||closed){err=errno?errno:EIO;break;}
        if(i>=0){bind_times[i]=b-a;listen_times[i]=kind==SOCK_STREAM?l-b:0;close_times[i]=d-c;}
    }
    char tag[96];
    memcpy(times,bind_times,sizeof bind_times);
    snprintf(tag,sizeof tag,"%s_bind",base);
    finish(tag,i<0?0:i,err);
    if(err)return;
    if(kind==SOCK_STREAM){
        memcpy(times,listen_times,sizeof listen_times);
        snprintf(tag,sizeof tag,"%s_listen",base);
        finish(tag,i,0);
    }
    memcpy(times,close_times,sizeof close_times);
    snprintf(tag,sizeof tag,"%s_close_%s",base,kind==SOCK_STREAM?"listening":"bound");
    finish(tag,i,0);
}
static int get_rcvbuf(int fd,int *value) {
    socklen_t len=sizeof(*value);
    return getsockopt(fd,SOL_SOCKET,SO_RCVBUF,value,&len)==0 && len==sizeof(*value)
        && *value>0;
}
static int option_contract(int kind) {
    int fd=socket(AF_INET,kind|SOCK_CLOEXEC,0), other=-1, rc=0;
    if(fd<0)return 1;
    int initial, first, value, alias;
    if(!get_rcvbuf(fd,&initial) || (other=dup(fd))<0){rc=2;goto end;}
    value=8192;
    if(setsockopt(other,SOL_SOCKET,SO_RCVBUF,&value,sizeof value) || !get_rcvbuf(fd,&first)
       || !get_rcvbuf(other,&alias) || alias!=first){
        rc=3;goto end;
    }
    value=16384;
    if(setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&value,sizeof value) || !get_rcvbuf(other,&value)
       || !get_rcvbuf(fd,&alias) || alias!=value || value==first){rc=4;goto end;}
    /* Check the copy only writes what the caller offered. */
    unsigned char bytes[2]={0,0x5a}, expected[sizeof value];
    memcpy(expected,&value,sizeof value);
    bytes[0]=(unsigned char)~expected[0];
    socklen_t len=1;
    if(getsockopt(other,SOL_SOCKET,SO_RCVBUF,bytes,&len) || len!=1 ||
       bytes[0]!=expected[0] || bytes[1]!=0x5a){rc=5;goto end;}
    close(other); other=-1; close(fd);
    fd=socket(AF_INET,kind|SOCK_CLOEXEC,0);
    if(fd<0 || !get_rcvbuf(fd,&value) || value!=initial)rc=6;
end:
    if(other>=0)close(other);
    if(fd>=0)close(fd);
    return rc;
}
static int mincore_contract(void) {
    unsigned char vec[3]={255,255,255};
    unsigned char *p=mmap(NULL,3*PG,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)return 1;
    int rc=0;
    if(mincore(p,3*PG,vec) || (vec[0]&1) || (vec[1]&1) || (vec[2]&1)){rc=2;goto end;}
    ((volatile unsigned char*)p)[PG]=0x6d;
    /* Fault-around may legitimately populate neighbors. The touched page
       itself must be resident regardless of how many frames were prepared. */
    if(mincore(p,3*PG,vec) || !(vec[1]&1)){rc=3;goto end;}
    vec[1]=0;
    if(mprotect(p+PG,PG,PROT_NONE) || mincore(p,3*PG,vec) || !(vec[1]&1)){rc=4;goto end;}
    if(munmap(p+PG,PG)){rc=5;goto end;}
    if(mincore(p,3*PG,vec)!=-1 || errno!=ENOMEM)rc=6;
end:
    munmap(p,3*PG);
    return rc;
}
int main(int argc,char **argv) {
    if(sysconf(_SC_PAGESIZE)!=(long)PG)return 2;
    const int is_linux=argc>1 && !strcmp(argv[1],"linux");
    out=is_linux?stdout:fopen(ROOT "/result.txt","w");
    if(!out)return 3;
    setvbuf(out,NULL,_IOLBF,0);
    fprintf(out,"gap: begin\n");
    SAMPLE("getpid_control",MAX,getpid(),r>0);
#ifndef GAP_NET_ONLY
    random_sizes();
#endif
    inet_ops(SOCK_DGRAM); inet_ops(SOCK_STREAM);
    inet_phases(SOCK_DGRAM); inet_phases(SOCK_STREAM);
#ifdef GAP_NET_ONLY
    int tcp=0, udp=0, mm=0;
#else
    memory(PG); memory(256*PG); memory(4096*PG);
    metadata("/tmp","tmp");
    metadata(ROOT,"fat");
    fat_rename_crowded();
    int tcp=option_contract(SOCK_STREAM), udp=option_contract(SOCK_DGRAM), mm=mincore_contract();
#endif
    fprintf(out,"gap-check: tcp_option=%d udp_option=%d mincore=%d\n",tcp,udp,mm);
    fprintf(out,"gap: done\n");
    int r=fflush(out);
    if(!is_linux){int e=fsync(fileno(out));int c=fclose(out);if(e||c)r=-1;}
    return r?4:(tcp||udp||mm)?5:0;
}
