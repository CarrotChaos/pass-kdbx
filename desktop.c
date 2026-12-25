#include "pass.h"
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <linux/magic.h>
#include <openssl/sha.h>
#include <sys/vfs.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <wordexp.h>
#include <signal.h>

static volatile sig_atomic_t cancelled, editor_pid;

static void interrupt_editor(int sig)
{
    cancelled=1;
    if (editor_pid>0) kill(editor_pid,sig);
}

static bool waited(pid_t pid)
{
    int status;
    while (waitpid(pid,&status,0)<0) if (errno!=EINTR) syserr("waitpid");
    return WIFEXITED(status) && !WEXITSTATUS(status);
}

/* For a menu, stage the labels in RAM so the two directions cannot deadlock. */
static bool run(char *const argv[], const char *input, Buf *output)
{
    int p[2], labels=-1;
    if (input && output) {
        labels=memfd_create("pass-labels",MFD_CLOEXEC);
        if (labels<0) syserr("menu input");
        write_all(labels,input,strlen(input));
        if (lseek(labels,0,SEEK_SET)<0) syserr("menu input");
    }
    if ((input || output) && pipe2(p,O_CLOEXEC)) syserr("pipe");
    pid_t pid=fork();
    if (pid<0) syserr("fork");
    if (!pid) {
        if (input && dup2(output?labels:p[0],0)<0) _exit(1);
        if (output && dup2(p[1],1)<0) _exit(1);
        if (input && !output && dup2(2,1)<0) _exit(1);
        execvp(argv[0],argv);
        perror(argv[0]); _exit(127);
    }
    if (labels>=0) close(labels);
    if (output) {
        close(p[1]); *output=read_fd(p[0],LIMIT); close(p[0]);
    } else if (input) {
        close(p[0]); write_all(p[1],input,strlen(input)); close(p[1]);
    }
    return waited(pid);
}

static char *one_line(Buf b)
{
    if (b.n && b.p[b.n-1]=='\n') b.p[--b.n]=0;
    if (b.n>INPUT_LIMIT || memchr(b.p,0,b.n) || memchr(b.p,'\n',b.n))
        fail("invalid helper response");
    return (char *)b.p;
}

char *choose(bool rofi,const char *label,int lines,const char *items)
{
    char n[16];
    snprintf(n,sizeof n,"%d",lines);
    char *dm[]={"dmenu","-i","-l",n,"-p",(char *)label,NULL};
    char *rf[]={"rofi","-dmenu","-i","-no-custom","-no-sort","-disable-history","-l",n,"-p",(char *)label,NULL};
    Buf answer={0};
    if (!run(rofi?rf:dm,items,&answer)) { release(&answer); return NULL; }
    return one_line(answer);
}

char *prompt(const char *msg)
{
    char *program=getenv("PASS_PROMPT");
    if (!program || !*program) program=sibling("passprompt");
    Buf out;
    if (!run((char *[]){program,"--message",(char *)msg,NULL},NULL,&out))
        fail("secret prompt failed or cancelled");
    return one_line(out);
}

void qr(const char *password)
{
    if (!*password) fail("empty password");
    if (!run((char *[]){sibling("qr"),(char *)password,NULL},NULL,NULL))
        fail("qr helper failed");
}

void otp(const char *secret)
{
    if (!*secret) fail("no OTP secret");
    char *program=sibling("otp");
    Buf out;
    if (!run((char *[]){program,(char *)secret,NULL},NULL,&out)) fail("OTP helper failed");
    char *code=one_line(out);
    if (strlen(code)!=6 || strspn(code,"0123456789")!=6) fail("expected a six-digit OTP");
    clipboard(code);
    wipe_text(code); free(program);
}

static char *edit_dir;

static int remove_file(const char *p, const struct stat *st, int type, struct FTW *ftw)
{
    (void)st; (void)type; (void)ftw;
    return remove(p);
}

static void cleanup(void)
{
    if (edit_dir && nftw(edit_dir,remove_file,16,FTW_DEPTH|FTW_PHYS|FTW_MOUNT))
        fprintf(stderr,"pass: warning: check private editor directory %s\n",edit_dir);
    edit_dir=NULL;
}

/* Recognize names and distro alternatives (vi -> vim.tiny, for example).
 * Keep all changes local to this editor process. */
static bool vim_family(const char *program)
{
    const char *base=strrchr(program,'/');
    base=base?base+1:program;
    if (!strcmp(base,"nvim") || !strcmp(base,"vim") || !strcmp(base,"gvim") ||
        !strncmp(base,"vim.",4) || !strncmp(base,"nvim.",5)) return true;
    if (strcmp(base,"vi")) return false;
    const char *path=getenv("PATH");
    char *copy=format("%s",path?path:"/usr/bin:/bin"), *rest=copy, *dir;
    bool result=false;
    while ((dir=strsep(&rest,":"))) {
        char *candidate=strchr(program,'/')?format("%s",program):format("%s/vi",*dir?dir:".");
        if (!access(candidate,X_OK)) {
            char *actual=realpath(candidate,NULL);
            if (actual) {
                const char *name=strrchr(actual,'/');
                result=name && (!strncmp(name+1,"vim",3) || !strncmp(name+1,"nvim",4));
                free(actual);
            }
            free(candidate);
            break;
        }
        free(candidate);
    }
    free(copy);
    return result;
}

char *edit_text(const char *text)
{
    char *editor=getenv("EDITOR");
    if (!editor || !*editor) editor=getenv("VISUAL");
    if (!editor || !*editor) editor="vi";
    wordexp_t args={0};
    if (wordexp(editor,&args,WRDE_NOCMD|WRDE_UNDEF) || !args.we_wordc)
        fail("invalid EDITOR command");
    struct statfs info;
    if (statfs("/dev/shm",&info) || info.f_type!=TMPFS_MAGIC) fail("edit requires /dev/shm on tmpfs");
    const int signals[]={SIGHUP,SIGINT,SIGQUIT,SIGTERM};
    struct sigaction saved[4], handler={.sa_handler=interrupt_editor};
    sigemptyset(&handler.sa_mask);
    for (int i=0;i<4;i++)
        if (sigaction(signals[i],&handler,&saved[i])) syserr("editor signal handler");
    char *dir=format("/dev/shm/pass-edit.XXXXXX");
    if (!mkdtemp(dir)) syserr("/dev/shm");
    edit_dir=dir;
    if (atexit(cleanup)) { cleanup(); fail("cannot register editor cleanup"); }
    char *path=format("%s/entry.txt",dir);
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if (fd<0) syserr(path);
    write_all(fd,text,strlen(text));
    if (close(fd)) syserr(path);
    bool vim=vim_family(args.we_wordv[0]);
    const char *private_mode=getenv("PASS_PRIVATE_EDITOR");
    bool isolated=private_mode && !strcmp(private_mode,"1");

    /* --cmd runs before the user's config. Reapply the options when reading
     * and writing the entry, and after normal configuration has loaded. */
#define SECRET_OPTIONS "set noswapfile nobackup nowritebackup noundofile nomodeline"
    char *flags[]={
        "-n","-i","NONE",
        "--cmd",SECRET_OPTIONS,
        "--cmd","autocmd BufReadPre,BufReadPost,BufWritePre /dev/shm/pass-edit.*/entry.txt " SECRET_OPTIONS,
        "-c",SECRET_OPTIONS
    };
#undef SECRET_OPTIONS
    char *clean[]={"-u","NONE","--noplugin"};
    size_t count=sizeof flags/sizeof *flags, extra=sizeof clean/sizeof *clean;
    char **argv=alloc((args.we_wordc+count+extra+2)*sizeof *argv);
    size_t pos=0;
    argv[pos++]=args.we_wordv[0];
    if (vim) {
        if (isolated) {
            for (size_t i=0;i<extra;i++) argv[pos++]=clean[i];
        }
        for (size_t i=0;i<count;i++) argv[pos++]=flags[i];
        if (!isolated)
            fputs("Editing secrets with your editor configuration. Plugins can read this entry.\n",stderr);
    } else {
        fputs("Editing visible secrets in private tmpfs. Disable editor backups and history.\n",stderr);
    }
    for (size_t i=1;i<args.we_wordc;i++) argv[pos++]=args.we_wordv[i];
    argv[pos]=path;
    if (cancelled) fail("edit cancelled");
    pid_t pid=fork();
    if (pid<0) syserr("editor");
    if (!pid) {
        if (vim) {
            if (setenv("TMPDIR",dir,1) || setenv("XDG_STATE_HOME",dir,1) ||
                setenv("XDG_CACHE_HOME",dir,1) || setenv("NVIM_LOG_FILE","/dev/null",1))
                _exit(1);
        }
        execvp(argv[0],argv);
        perror(argv[0]); _exit(127);
    }
    editor_pid=pid;
    if (cancelled) kill(pid,SIGTERM);
    bool success=waited(pid);
    editor_pid=0;
    if (!success || cancelled) fail("editor cancelled or failed");
    free(argv); wordfree(&args);
    fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    struct stat st;
    if (fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
        st.st_uid!=geteuid()) fail("invalid editor output");
    Buf data=read_fd(fd,8*INPUT_LIMIT);
    close(fd);
    cleanup(); free(path); free(dir);
    for (int i=0;i<4;i++) sigaction(signals[i],&saved[i],NULL);
    if (cancelled) fail("edit cancelled");
    if (memchr(data.p,0,data.n)) fail("editor output contains NUL");
    return (char *)data.p;
}

static bool available(const char *name)
{
    const char *path=getenv("PATH");
    if (!path) return false;
    char *copy=format("%s",path), *rest=copy, *dir;
    bool ok=false;
    while ((dir=strsep(&rest,":"))) {
        if (!*dir) continue;
        char *candidate=format("%s/%s",dir,name);
        ok=!access(candidate,X_OK);
        free(candidate);
        if (ok) break;
    }
    free(copy); return ok;
}

static char *const writers[][6]={
    {"wl-copy",NULL},
    {"xclip","-selection","clipboard","-in",NULL},
    {"xsel","--clipboard","--input",NULL}
};
static char *const readers[][6]={
    {"wl-paste","--no-newline",NULL},
    {"xclip","-selection","clipboard","-out",NULL},
    {"xsel","--clipboard","--output",NULL}
};

int clear_main(int backend)
{
    Byte expected[32], actual[32];
    Buf digest=read_fd(0,32);
    if (digest.n!=32) return 1;
    memcpy(expected,digest.p,32); release(&digest);
    int null=open("/dev/null",O_RDWR);
    if (null<0 || dup2(null,0)<0) return 1;
    unsigned left=30;
    while (left) left=sleep(left);
    if (available(readers[backend][0])) {
        Buf b;
        if (!run(readers[backend],NULL,&b)) return 1;
        if (!SHA256(b.p,b.n,actual)) return 1;
        release(&b);
        if (memcmp(actual,expected,32)) return 0;
    }
    if (backend==0) return !run((char *[]){"wl-copy","--clear",NULL},NULL,NULL);
    if (backend==2) return !run((char *[]){"xsel","--clipboard","--clear",NULL},NULL,NULL);
    return !run(writers[1],"",NULL);
}

void clipboard(const char *text)
{
    if (!text || !*text) fail("requested field is empty");
    int backend=-1;
    if (getenv("WAYLAND_DISPLAY") && available("wl-copy")) backend=0;
    else if (available("xclip")) backend=1;
    else if (available("xsel")) backend=2;
    else if (available("wl-copy")) backend=0;
    if (backend<0) fail("install wl-clipboard, xclip or xsel");
    Byte hash[32];
    if (!SHA256((const Byte *)text,strlen(text),hash)) fail("clipboard digest failed");
    if (!run(writers[backend],text,NULL)) fail("clipboard command failed");
    int p[2];
    if (pipe2(p,O_CLOEXEC)) syserr("clipboard timer");
    pid_t pid=fork();
    if (pid<0) syserr("clipboard timer");
    if (!pid) {
        char id[2]={(char)('0'+backend),0};
        int null=open("/dev/null",O_RDWR);
        if (setsid()<0 || null<0 || dup2(p[0],0)<0 || dup2(null,1)<0 || dup2(null,2)<0)
            _exit(1);
        close_range(3,~0U,0);
        execl("/proc/self/exe","pass-clear",id,(char *)NULL);
        _exit(1);
    }
    close(p[0]); write_all(p[1],hash,32); close(p[1]);
    fputs("Copied. Clipboard cleanup scheduled in 30 seconds.\n",stderr);
}
