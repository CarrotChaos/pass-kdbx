#include "pass.h"
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libgen.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

_Noreturn void fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap,fmt);
    fputs("pass: ",stderr);
    vfprintf(stderr,fmt,ap);
    va_end(ap);
    fputc('\n',stderr);
    exit(1);
}

_Noreturn void syserr(const char *what) { fail("%s: %s",what,strerror(errno)); }

char *format(const char *fmt, ...)
{
    va_list ap;
    char *s;
    va_start(ap,fmt);
    if (vasprintf(&s,fmt,ap)<0) fail("out of memory");
    va_end(ap);
    return s;
}

void *alloc(size_t n)
{
    void *p=calloc(1,n?n:1);
    if (!p) fail("out of memory");
    return p;
}

void wipe_text(char *s)
{
    if (s) { explicit_bzero(s,strlen(s)); free(s); }
}

unsigned number(const char *s, unsigned low, unsigned high)
{
    errno=0;
    unsigned long n=strtoul(s,NULL,10);
    if (!*s || s[strspn(s,"0123456789")] || errno || n<low || n>high)
        fail("expected an integer from %u to %u",low,high);
    return n;
}

void random_bytes(void *dst, size_t len)
{
    if (len>INT_MAX || RAND_bytes(dst,(int)len)!=1) fail("random source failed");
}

static unsigned uniform(unsigned bound)
{
    uint32_t x;
    do random_bytes(&x,sizeof x); while (x < (uint32_t)(-bound)%bound);
    return x%bound;
}

static const char *const exclusions[4]={"--no-upper","--no-lower","--no-numbers","--no-symbols"};

/* The add form must be able to report invalid settings without leaving curses. */
const char *parse_generation(Generation *gen, int argc, char *const argv[])
{
    *gen=(Generation){25,15};
    bool have_length=false;
    for (int i=0;i<argc;i++) {
        const char *s=argv[i];
        if (!strcmp(s,"--length")) {
            if (++i==argc) return "Missing password length";
            s=argv[i];
        } else if (*s=='-') {
            int j=0;
            while (j<4 && strcmp(exclusions[j],s)) j++;
            if (j==4) return "Unknown password generation option";
            gen->mask&=~(1u<<j);
            continue;
        }
        if (have_length) return "Specify the password length only once";
        unsigned long len=strtoul(s,NULL,10);
        if (s[strspn(s,"0123456789")] || len<1 || len>4096)
            return "Length must be 1 to 4096";
        gen->length=(unsigned)len;
        have_length=true;
    }
    return gen->mask?NULL:"Keep at least one character group";
}

static const char *const group_names[4]={"uppercase letters","lowercase letters","numbers","symbols"};

void generation_summary(Generation gen, char summary[160])
{
    char groups[80]="";
    unsigned left=gen.mask;
    for (int i=0;i<4;i++) {
        unsigned bit=1u<<i;
        if (!(left & bit)) continue;
        left&=~bit;
        if (*groups) strcat(groups,left?", ":" and ");
        strcat(groups,group_names[i]);
    }
    snprintf(summary,160,"The password will be %u character%s long and use %s.",
             gen.length,gen.length==1?"":"s",groups);
}

char *generate(Generation gen)
{
    unsigned length=gen.length, mask=gen.mask;
    const char *groups[]={"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz",
                         "0123456789","!@#$%^&*()-_=+[]{};:,.?/|~<>"};
    const char *enabled[4];
    char alphabet[128]="";
    unsigned count=0;
    for (int i=0;i<4;i++) if (mask & (1u<<i)) {
        enabled[count++]=groups[i];
        strcat(alphabet,groups[i]);
    }
    if (!count) fail("enable at least one character group");
    char *result=alloc(length+1);
    for (unsigned i=0;i<length;i++) {
        const char *pool=(length>=count && i<count)?enabled[i]:alphabet;
        result[i]=pool[uniform(strlen(pool))];
    }
    for (unsigned i=length;i>1;i--) {
        unsigned j=uniform(i);
        char t=result[i-1]; result[i-1]=result[j]; result[j]=t;
    }
    return result;
}

void append(Buf *b, const void *p, size_t n)
{
    if (n>LIMIT-b->n) fail("database exceeds 256 MiB limit");
    if (b->n+n+1>b->cap) {
        size_t cap=(b->n+n+1)*3/2+128;
        Byte *q=alloc(cap);
        if (b->n) memcpy(q,b->p,b->n);
        if (b->p) { explicit_bzero(b->p,b->n); free(b->p); }
        b->p=q; b->cap=cap;
    }
    if (n) memcpy(b->p+b->n,p,n);
    b->n+=n;
    b->p[b->n]=0;
}

void release(Buf *b)
{
    if (b->p) { explicit_bzero(b->p,b->n); free(b->p); }
    *b=(Buf){0};
}

Buf read_fd(int fd, size_t limit)
{
    Buf b={0};
    Byte chunk[16384];
    for (;;) {
        ssize_t n=read(fd,chunk,sizeof chunk);
        if (n<0 && errno==EINTR) continue;
        if (n<0) syserr("read");
        if ((size_t)n>limit-b.n) fail("input too large");
        append(&b,chunk,n);
        if (!n) break;
    }
    explicit_bzero(chunk,sizeof chunk);
    return b;
}

void write_all(int fd, const void *p, size_t n)
{
    while (n) {
        ssize_t w=write(fd,p,n);
        if (w<0 && errno==EINTR) continue;
        if (w<=0) syserr("write");
        p=(const Byte *)p+w; n-=w;
    }
}

/* Only encrypted bytes or non-secret preferences ever reach this writer. */
void commit(const char *path, Buf b, const struct stat *expected, bool create)
{
    char *copy=format("%s",path), *dir=dirname(copy);
    char *tmp=format("%s/.pass.XXXXXX",dir);
    int d=open(dir,O_CLOEXEC|O_DIRECTORY|O_RDONLY);
    if (d<0) syserr(dir);
    int fd=mkostemp(tmp,O_CLOEXEC);
    if (fd<0) syserr(dir);
    write_all(fd,b.p,b.n);
    if (fsync(fd) || close(fd)) { unlink(tmp); syserr("sync file"); }
    if (expected) {
        struct stat st;
        if (lstat(path,&st) || st.st_ino!=expected->st_ino || st.st_dev!=expected->st_dev ||
            st.st_size!=expected->st_size || st.st_ctim.tv_sec!=expected->st_ctim.tv_sec ||
            st.st_ctim.tv_nsec!=expected->st_ctim.tv_nsec || st.st_nlink!=1) {
            unlink(tmp);
            fail("database changed or has multiple links, refusing to replace it");
        }
    }
    if (renameat2(AT_FDCWD,tmp,AT_FDCWD,path,create?RENAME_NOREPLACE:0)) {
        int e=errno; unlink(tmp); errno=e; syserr(path);
    }
    if (fsync(d)) fprintf(stderr,"pass: warning: could not sync directory %s\n",dir);
    close(d); free(tmp); free(copy);
}

char *b64(const void *p, size_t n)
{
    char *out=alloc(4*((n+2)/3)+1);
    if (EVP_EncodeBlock((Byte *)out,p,n)<0) fail("base64 encoding failed");
    return out;
}

char *sibling(const char *name)
{
    char path[PATH_MAX+1];
    ssize_t n=readlink("/proc/self/exe",path,PATH_MAX);
    if (n<=0 || n==PATH_MAX) fail("cannot locate pass executable");
    path[n]=0;
    return format("%s/%s",dirname(path),name);
}
