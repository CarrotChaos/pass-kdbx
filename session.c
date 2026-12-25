#include "pass.h"
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <poll.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/file.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <openssl/sha.h>

static char *home(void)
{
    char *p=getenv("HOME");
    if (!p || *p!='/') fail("set HOME to an absolute directory");
    return p;
}

static char *fingerprint(const char *path)
{
    Byte hash[32];
    if (!SHA256((const Byte *)path,strlen(path),hash)) fail("path digest failed");
    char *hex=alloc(65);
    for (int i=0;i<32;i++) snprintf(hex+i*2,3,"%02x",hash[i]);
    return hex;
}

static char *state(const char *name)
{
    char *dir=format("%s/.pass-kdbx",home());
    if (mkdir(dir,0700) && errno!=EEXIST) syserr(dir);
    struct stat st;
    if (lstat(dir,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077))
        fail("%s must be private and owned by you",dir);
    char *p=format("%s/%s",dir,name);
    free(dir);
    return p;
}

static char *preference(const char *name, const char *value)
{
    char *p=state(name);
    if (value) {
        commit(p,(Buf){(Byte *)value,strlen(value),0},NULL,false);
        free(p);
        return NULL;
    }
    int fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0 && errno==ENOENT) { free(p); return NULL; }
    if (fd<0) syserr(p);
    Buf b=read_fd(fd,4096);
    close(fd); free(p);
    if (!b.n || memchr(b.p,0,b.n)) fail("invalid selection file");
    return (char *)b.p;
}

char *database_path(const char *arg)
{
    const char *p=arg;
    if (!p) p=getenv("PASS_DB");
    if (!p || !*p) p=preference("active",NULL);
    if (!p) p=format("%s/Passwords.kdbx",home());
    if (strpbrk(p,"\r\n") || p[strlen(p)-1]=='/') fail("invalid database filename");
    char *full=realpath(p,NULL);
    if (full) return full;
    if (errno!=ENOENT) syserr(p);
    char *a=format("%s",p), *b=format("%s",p);
    char *dir=realpath(dirname(a),NULL);
    if (!dir) syserr(p);
    full=format("%s%s%s",dir,strcmp(dir,"/")?"/":"",basename(b));
    free(dir); free(a); free(b);
    return full;
}

void select_db(const char *path) { preference("active",path); }

unsigned idle_time(const char *path, int new_value)
{
    char *id=fingerprint(path);
    char *name=format("timeout-%s",id);
    free(id);
    if (new_value>=0) {
        char *v=format("%d",new_value);
        preference(name,v); free(v); free(name);
        return new_value;
    }
    char *v=preference(name,NULL);
    unsigned seconds=v?number(v,0,MAX_IDLE):300;
    free(name); free(v);
    return seconds;
}

/* The pipes exist in an owner-only tmpfs directory. Requests are smaller
 * than PIPE_BUF and have independent random reply pipes. No regular file
 * ever contains a key. Processes running as this user are trusted. */
static char *pipe_path(const char *name)
{
    struct statfs fs;
    if (statfs("/dev/shm",&fs) || fs.f_type!=TMPFS_MAGIC) fail("cache requires /dev/shm on tmpfs");
    if (strlen(name)!=64 || strspn(name,"0123456789abcdef")!=64) fail("invalid cache id");
    char *dir=format("/dev/shm/pass-kdbx-%u",geteuid());
    if (mkdir(dir,0700) && errno!=EEXIST) syserr(dir);
    struct stat st;
    if (lstat(dir,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077))
        fail("unsafe cache directory");
    char *path=format("%s/%s",dir,name);
    free(dir);
    return path;
}

static int open_pipe(const char *name, int mode)
{
    int fd=open(name,mode|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -1;
    struct stat st;
    if (fstat(fd,&st) || !S_ISFIFO(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077))
        fail("unsafe cache pipe");
    return fd;
}

typedef struct { char op, id[65]; } Request;

static int agent_pipe(const char *path)
{
    char *id=fingerprint(path), *name=pipe_path(id);
    int fd=open_pipe(name,O_WRONLY);
    if (fd<0 && errno!=ENXIO && errno!=ENOENT) syserr("cache pipe");
    free(id); free(name);
    return fd;
}

static ssize_t request(const char *path,char op,void *result,size_t size)
{
    int fd=agent_pipe(path);
    if (fd<0) return 0;
    Request req={.op=op};
    Byte random[32];
    random_bytes(random,32);
    for (int i=0;i<32;i++) snprintf(req.id+2*i,3,"%02x",random[i]);
    char *reply=pipe_path(req.id);
    if (mkfifo(reply,0600)) syserr("cache reply");
    int receive=open_pipe(reply,O_RDWR);
    struct pollfd p={receive,POLLIN,0};
    ssize_t n=-1;
    /* A pre-upgrade agent cannot answer menu hints. Fall back promptly. */
    int timeout=op=='M'?100:2000;
    if (receive>=0 && write(fd,&req,sizeof req)==sizeof req && poll(&p,1,timeout)>0)
        n=read(receive,result,size);
    close(fd); close(receive); unlink(reply); free(reply);
    return n;
}

bool cached(const char *path, Session *key)
{
    ssize_t n=request(path,'G',key,sizeof *key);
    return n==sizeof *key || n==32; /* Legacy agents sent the composite alone. */
}

void last_entry(const char *path,char uuid[UUID_SIZE])
{
    if (request(path,'M',uuid,UUID_SIZE)!=UUID_SIZE) *uuid=0;
    uuid[UUID_SIZE-1]=0;
}

/* One atomic message, with no reply pipe. A nonzero final byte marks inline
 * data, which older agents ignore. Neither menu operation renews the key. */
void remember_entry(const char *path,const char *uuid,unsigned seconds)
{
    int fd=agent_pipe(path);
    if (fd<0) return;
    Request req={.op='R',.id={[64]=1}};
    if (seconds && strlen(uuid)==UUID_SIZE-1) memcpy(req.id,uuid,UUID_SIZE);
    memcpy(req.id+UUID_SIZE,&seconds,sizeof seconds);
    if (write(fd,&req,sizeof req)!=sizeof req) fputs("pass: menu selection not saved\n",stderr);
    close(fd);
}

/* Publish an updated transform only to an existing, matching session.
 * Never restart the timer or resurrect an expired/closed session on save. */
typedef struct { Byte previous[32]; Derived derived; } Update;
typedef struct { Request request; Update update; } Packet;
_Static_assert(sizeof(Packet)<=512,"cache update must be an atomic pipe write");

void refresh_session(const char *path, Byte previous[32], const Derived *derived)
{
    Byte zero[32]={0};
    if (!memcmp(previous,zero,32)) return; /* legacy agent */
    int fd=agent_pipe(path);
    if (fd<0) return;
    Packet msg={.request.op='U',.update.derived=*derived};
    memcpy(msg.update.previous,previous,32);
    ssize_t n=write(fd,&msg,sizeof msg);
    explicit_bzero(&msg,sizeof msg);
    close(fd);
    if (n!=sizeof msg) fputs("pass: cache refresh skipped\n",stderr);
}

void lock_db(const char *path)
{
    Byte ack=0;
    ssize_t n=request(path,'L',&ack,1);
    if (n && (n!=1 || ack!='K')) fail("could not confirm cache shutdown");
}

uint32_t session_seconds(const char *path, bool activity)
{
    uint32_t seconds=0;
    ssize_t n=request(path,activity?'T':'S',&seconds,sizeof seconds);
    if (n && n!=sizeof seconds) fail("no status reply, reopen the database if upgrading");
    return seconds;
}

static void arm(int timer, unsigned timeout)
{
    struct itimerspec t={.it_value.tv_sec=timeout};
    if (timerfd_settime(timer,0,&t,NULL)) _exit(1);
}

int agent_main(const char *name, unsigned timeout)
{
    Session key={0};
    char *pipe=pipe_path(name);
    if (mkfifo(pipe,0600) && errno!=EEXIST) return 1;
    int fd=open_pipe(pipe,O_RDWR);
    if (fd<0 || flock(fd,LOCK_EX|LOCK_NB)) return 1;
    int timer=timerfd_create(CLOCK_BOOTTIME,TFD_CLOEXEC);
    if (timer<0 || mlock(&key,sizeof key) || recv(0,&key,sizeof key,0)!=sizeof key) return 1;
    arm(timer,timeout);
    if (send(0,"K",1,MSG_NOSIGNAL)!=1) return 1;
    close(0);
    char last[UUID_SIZE]={0};
    int expiry=timerfd_create(CLOCK_BOOTTIME,TFD_CLOEXEC|TFD_NONBLOCK);
    struct pollfd waiters[]={{timer,POLLIN,0},{fd,POLLIN,0},{expiry,POLLIN,0}};
    int reply=-1;
    for (;;) {
        if (poll(waiters,3,-1)<0 || waiters[0].revents) break;
        if (waiters[2].revents) {
            arm(expiry,0);
            memset(last,0,sizeof last);
        }
        if (!waiters[1].revents) continue;
        if (!(waiters[1].revents&POLLIN)) break;
        Request req;
        if (read(fd,&req,sizeof req)!=sizeof req) continue;
        if (req.op=='R' && req.id[64]==1 && expiry>=0) {
            unsigned seconds;
            memcpy(&seconds,req.id+UUID_SIZE,sizeof seconds);
            if (seconds>MAX_IDLE || req.id[UUID_SIZE-1] || (!seconds && *req.id)) continue;
            memcpy(last,req.id,sizeof last);
            arm(expiry,*last?seconds:0);
            continue;
        }
        if (req.id[64]) continue;
        if (req.op=='U') {
            Update u;
            if (read(fd,&u,sizeof u)==sizeof u && !memcmp(u.previous,key.derived.header,32))
                key.derived=u.derived;
            explicit_bzero(&u,sizeof u);
            continue;
        }
        char *out=pipe_path(req.id);
        reply=open_pipe(out,O_WRONLY);
        free(out);
        if (req.op=='L') break;
        if (reply>=0 && req.op=='M') {
            ssize_t sent=write(reply,last,sizeof last);
            (void)sent;
        }
        /* Status never returns key material and never renews the timer. */
        if (reply>=0 && (req.op=='S' || req.op=='T')) {
            if (req.op=='T') arm(timer,timeout);
            struct itimerspec current;
            if (!timerfd_gettime(timer,&current)) {
                uint32_t left=current.it_value.tv_sec+(current.it_value.tv_nsec!=0);
                ssize_t sent=write(reply,&left,sizeof left);
                (void)sent;
            }
        }
        if (reply>=0 && req.op=='G' && write(reply,&key,sizeof key)==sizeof key)
            arm(timer,timeout);
        if (reply>=0) close(reply);
        reply=-1;
    }
    explicit_bzero(&key,sizeof key);
    unlink(pipe);
    close(fd);
    if (reply>=0) {
        ssize_t sent=write(reply,"K",1);
        close(reply);
        if (sent!=1) return 1;
    }
    return 0;
}

void remember(const char *path, Session *key, unsigned timeout)
{
    lock_db(path);
    if (!timeout) return;
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)) syserr("cache control socket");
    char *seconds=format("%u",timeout), *id=fingerprint(path);
    pid_t pid=fork();
    if (pid<0) syserr("start cache");
    if (!pid) {
        if (setsid()<0 || dup2(pair[1],0)<0) _exit(1);
        close(1); close(2);
        close_range(3,~0U,0);
        execl("/proc/self/exe","pass-agent",seconds,id,(char *)NULL);
        _exit(1);
    }
    close(pair[1]); free(seconds); free(id);
    Byte ack=0;
    if (send(pair[0],key,sizeof *key,MSG_NOSIGNAL)!=sizeof *key || recv(pair[0],&ack,1,0)!=1 || ack!='K')
        fail("unable to start locked-memory cache (check mlock limits or use --timeout 0)");
    close(pair[0]);
}
