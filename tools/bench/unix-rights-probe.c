/* Same-ELF Unix socket copy and descriptor-custody cost, with no wait loop. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { RIGHTS=32, PAYLOAD=128, N=1024, WARM=32 };
static uint64_t samples[2][N];
static void require(int x,const char *why) {
    if(!x){fprintf(stderr,"unix-rights: FAIL stage=%s errno=%d\n",why,errno);_Exit(2);}
}
static uint64_t now(void) {
    struct timespec t;
    require(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int cmp(const void *p,const void *q) {
    uint64_t a=*(const uint64_t *)p,b=*(const uint64_t *)q;
    return (a>b)-(a<b);
}
static void emit(FILE *out,const char *kind,unsigned nfd,unsigned bytes,const char *op,uint64_t *v) {
    qsort(v,N,sizeof(*v),cmp);
    fprintf(out,"unix-rights: case type=%s rights=%u bytes=%u op=%s n=%d p50=%" PRIu64
        " p99=%" PRIu64 " max=%" PRIu64 "\n",kind,nfd,bytes,op,N,
        v[(N*50+99)/100-1],v[(N*99+99)/100-1],v[N-1]);
}
static void run(FILE *out,int typ,unsigned nfd,unsigned bytes,int pipefd[RIGHTS][2]) {
    int s[2];
    require(socketpair(AF_UNIX,typ|SOCK_CLOEXEC,0,s)==0,"socketpair");
    const char *kind=typ==SOCK_STREAM?"stream":"seqpacket";
    for(int k=-WARM;k<N;++k) {
        unsigned char tx[PAYLOAD]={0},rx[PAYLOAD]={0};
        for(unsigned i=0;i<bytes;i++)tx[i]=(unsigned char)((i*17u+(unsigned)k)&255u);
        struct iovec a={.iov_base=tx,.iov_len=bytes}, b={.iov_base=rx,.iov_len=bytes};
        union { struct cmsghdr a; unsigned char b[CMSG_SPACE(RIGHTS*sizeof(int))]; } ac={0},bc={0};
        struct msghdr send={.msg_iov=&a,.msg_iovlen=1},recv={.msg_iov=&b,.msg_iovlen=1};
        if(nfd){
            send.msg_control=ac.b; send.msg_controllen=CMSG_SPACE(nfd*sizeof(int));
            recv.msg_control=bc.b; recv.msg_controllen=CMSG_SPACE(nfd*sizeof(int));
            struct cmsghdr *h=CMSG_FIRSTHDR(&send);
            require(h!=NULL,"send cmsg");
            h->cmsg_len=CMSG_LEN(nfd*sizeof(int)); h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS;
            for(unsigned i=0;i<nfd;i++)memcpy(CMSG_DATA(h)+i*sizeof(int),&pipefd[i][0],sizeof(int));
        }
        uint64_t first=now();
        long wr=syscall(SYS_sendmsg,s[0],&send,MSG_NOSIGNAL);
        uint64_t middle=now();
        long rd=syscall(SYS_recvmsg,s[1],&recv,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);
        uint64_t last=now();
        require(wr==(long)bytes && rd==(long)bytes && first<=middle && middle<=last,"message exchange");
        require(!memcmp(tx,rx,bytes) && !(recv.msg_flags&(MSG_TRUNC|MSG_CTRUNC)),"message exact");
        if(nfd) {
            struct cmsghdr *h=CMSG_FIRSTHDR(&recv);
            require(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS
                && h->cmsg_len==CMSG_LEN(nfd*sizeof(int)) && !CMSG_NXTHDR(&recv,h),"rights exact");
            for(unsigned i=0;i<nfd;i++) {
                int fd;
                memcpy(&fd,CMSG_DATA(h)+i*sizeof(int),sizeof(fd));
                require(fd>=0 && fd!=pipefd[i][0] && (fcntl(fd,F_GETFD)==FD_CLOEXEC),"rights cloexec");
                if(k==-WARM || k==N-1) {
                    unsigned char sent=(unsigned char)(i+7u), got=0;
                    require(write(pipefd[i][1],&sent,1)==1,"seed rights test");
                    require(read(fd,&got,1)==1 && got==sent,"rights identity/order");
                }
                require(close(fd)==0,"release new descriptor");
            }
        }
        if(k>=0){samples[0][k]=middle-first;samples[1][k]=last-middle;}
    }
    emit(out,kind,nfd,bytes,"send",samples[0]);
    emit(out,kind,nfd,bytes,"recv",samples[1]);
    require(close(s[0])==0 && close(s[1])==0,"close pair");
}
int main(int argc,char **argv) {
    const int linux_mode=argc==2&&!strcmp(argv[1],"linux");
    require(argc==1||linux_mode,"argv");
    FILE *out=linux_mode?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    require(out!=NULL,"output");
    int pipefd[RIGHTS][2];
    for(unsigned i=0;i<RIGHTS;i++)require(pipe2(pipefd[i],O_CLOEXEC|O_NONBLOCK)==0,"pipe2");
    fputs("unix-rights: begin v=1\n",out);
    for(int t=0;t<2;t++) {
        int kind=t==0?SOCK_STREAM:SOCK_SEQPACKET;
        run(out,kind,0,1,pipefd);
        run(out,kind,0,PAYLOAD,pipefd);
        run(out,kind,1,1,pipefd);
        run(out,kind,8,1,pipefd);
        run(out,kind,RIGHTS,1,pipefd);
    }
    for(unsigned i=0;i<RIGHTS;i++)require(close(pipefd[i][0])==0&&close(pipefd[i][1])==0,"close fixture pipes");
    fputs("unix-rights: end cases=20\n",out);
    require(fflush(out)==0,"output flush");
    if(!linux_mode) { require(fsync(fileno(out))==0,"output sync"); require(fclose(out)==0,"output close"); }
    return 0;
}
