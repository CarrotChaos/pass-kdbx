#include "pass.h"
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <openssl/sha.h>

static void usage(void)
{
    puts("Usage: pass [--db FILE] COMMAND\n"
         "  init [FILE]                 Create a vault. Enter accepts each default.\n"
         "  open [FILE] [--timeout SEC] Open the TUI (default 300 seconds)\n"
         "  lock [FILE]                 Clear the cached unlock immediately\n"
         "In the TUI, close-without-locking keeps the timer running. lock-vault ends it.\n"
         "Optional launchers: open --dmenu or open --rofi.\n"
         "Selection: --db FILE, PASS_DB, last init/open, then ~/Passwords.kdbx.");
}

static void master(Byte out[32], bool fresh)
{
    char *pw=prompt(fresh?"New master password":"Master password");
    if (fresh) {
        if (!*pw) fail("new master password cannot be empty");
        char *again=prompt("Confirm new master password");
        if (strcmp(pw,again)) fail("passwords do not match");
        wipe_text(again);
    }
    Byte hash[32];
    if (!SHA256((Byte *)pw,strlen(pw),hash) || !SHA256(hash,32,out))
        fail("password digest failed");
    explicit_bzero(hash,32);
    wipe_text(pw);
}

static bool eq(const char *a,const char *b) { return !strcmp(a,b); }

typedef struct { Kdf kdf; int gzip; } Settings;

static void setting(Settings *s,const char *key,const char *v)
{
    Kdf *k=&s->kdf;
    if (eq(key,"--kdf")) {
        if (!strcasecmp(v,"argon2d")) k->type=ARGON_D;
        else if (!strcasecmp(v,"argon2id")) k->type=ARGON_ID;
        else fail("choose argon2d or argon2id");
    } else if (eq(key,"--memory-mib") || eq(key,"--memory-kib")) {
        if (k->memory) fail("provide memory only once");
        unsigned mult=eq(key,"--memory-mib")?1024:1;
        k->memory=number(v,1,1048576/mult)*mult;
    } else if (eq(key,"--iterations")) k->iterations=number(v,1,1000000000);
    else if (eq(key,"--parallelism")) k->lanes=number(v,1,256);
    else if (eq(key,"--compression")) {
        if (strcasecmp(v,"on") && strcasecmp(v,"off")) fail("choose compression on or off");
        s->gzip=!strcasecmp(v,"on");
    } else fail("unknown setting: %s",key);
}

static void ask(Settings *s,const char *key,const char *label,unsigned fallback)
{
    char value[64];
    fputs(label,stderr);
    if (fallback) fprintf(stderr," [%u]",fallback);
    fputs(": ",stderr); fflush(stderr);
    if (!fgets(value,sizeof value,stdin)) {
        if (ferror(stdin) || isatty(0)) fail("setup cancelled");
        return;
    }
    if (!strchr(value,'\n') && !feof(stdin)) fail("setting too long");
    value[strcspn(value,"\r\n")]=0;
    if (*value) setting(s,key,value);
}

static void create(const char *path,Settings s)
{
    struct stat st;
    if (lstat(path,&st)==0 || errno!=ENOENT) fail("cannot create %s (already exists or inaccessible)",path);
    Database db={0};
    Session key={0};
    set_kdf(&db,(Kdf){0});
    if (!s.kdf.type) ask(&s,"--kdf","KDF (argon2d or argon2id) [argon2d]",0);
    if (!s.kdf.memory) ask(&s,"--memory-mib","Memory in MiB",db.kdf.memory/1024);
    if (!s.kdf.iterations) ask(&s,"--iterations","Iterations",db.kdf.iterations);
    if (!s.kdf.lanes) ask(&s,"--parallelism","Parallelism",db.kdf.lanes);
    if (s.gzip<0) ask(&s,"--compression","GZip compression (on or off) [on]",0);
    set_kdf(&db,s.kdf);
    db.gzip=s.gzip!=0;
    init_tree(&db);
    master(key.composite,true);
    save(&db,path,&key,true);
    select_db(path);
    remember(path,&key,idle_time(path,300));
    explicit_bzero(&key,sizeof key);
    xmlFreeDoc(db.doc);
    printf("Created %s\n",path);
}

/* Run in a short-lived child. Only labels or explicitly requested output
 * go back to the interface. Never keep a decrypted vault in the TUI. */
void vault(const char *path,Task *task)
{
    Database db={0};
    Session session={0};
    bool rekey=task->cmd==REKEY;
    bool configure=task->cmd==KDF_SETTINGS;
    if (access(path,R_OK)) syserr(path);
    bool hit=!rekey && !configure && cached(path,&session);
    Byte previous[32];
    memcpy(previous,session.derived.header,32);
    if (hit && !unlock(&db,path,&session)) { lock_db(path); hit=false; }
    if (!hit) {
        if (task->cmd==RELOAD) fail("vault locked");
        explicit_bzero(&session,sizeof session);
        master(session.composite,false);
        if (!unlock(&db,path,&session)) fail("wrong password, unsupported composite key or damaged header");
    }
    const VaultInfo *prev=task->expected;
    if (prev && (prev->inode!=db.initial.st_ino ||
        prev->changed.tv_sec!=db.initial.st_ctim.tv_sec ||
        prev->changed.tv_nsec!=db.initial.st_ctim.tv_nsec))
        fail("database changed, press Ctrl-R and try again");
    if (rekey || configure) {
        if (rekey) master(session.composite,true);
        else {
            set_kdf(&db,task->kdf);
            db.gzip=task->gzip;
        }
        settings_changed(&db,rekey);
        save(&db,path,&session,false);
        remember(path,&session,idle_time(path,-1));
    } else {
        unsigned prior=idle_time(path,-1), duration=prior;
        if (task->cmd==OPEN_VAULT) {
            select_db(path);
            if (task->timeout>=0) duration=(unsigned)task->timeout;
            else if (!hit) duration=300;
            if (duration!=prior) idle_time(path,duration);
        }
        if (!hit || duration!=prior) {
            remember(path,&session,duration);
            memcpy(previous,session.derived.header,32);
        }
        if (!task->id && (task->cmd==OPEN_VAULT || task->cmd==RELOAD || task->cmd==SHOW)) {
            VaultInfo info={db.kdf,db.gzip,db.initial.st_ino,db.initial.st_ctim};
            if (fwrite(&info,sizeof info,1,stdout)!=1) syserr("vault settings");
        }
        if (entries(&db,task)) save(&db,path,&session,false);
        if (memcmp(previous,session.derived.header,32))
            refresh_session(path,previous,&session.derived);
    }
    explicit_bzero(&session,sizeof session);
    release(&db.extra); release(&db.binaries);
    xmlFreeDoc(db.doc);
}

int main(int argc,char **argv)
{
    umask(0077);
    struct rlimit zero={0,0};
    if (setrlimit(RLIMIT_CORE,&zero) || prctl(PR_SET_DUMPABLE,0)) syserr("disable core dumps");
    signal(SIGPIPE,SIG_IGN);
    /* Background workers re-exec to discard all inherited vault memory. */
    if (argc==3 && eq(argv[0],"pass-agent")) return agent_main(argv[2],number(argv[1],1,MAX_IDLE));
    if (argc==2 && eq(argv[0],"pass-clear")) return clear_main(number(argv[1],0,2));

    const char *cmd=NULL, *file=NULL;
    int timeout=-1, menu=0;
    Settings s={.gzip=-1};
    bool positional=false;
    for (int i=1;i<argc;i++) {
        char *a=argv[i];
        if (!positional && eq(a,"--")) { positional=true; continue; }
        if (!positional && (eq(a,"--help") || eq(a,"-h"))) { usage(); return 0; }
        if (!positional && a[0]=='-') {
            if (cmd && eq(cmd,"open") && (eq(a,"--dmenu") || eq(a,"--rofi"))) {
                menu=eq(a,"--dmenu")?1:2;
                continue;
            }
            if (++i==argc || !*argv[i]) fail("expected a value after %s",a);
            if (eq(a,"--db") && !file) file=argv[i];
            else if (cmd && eq(cmd,"open") && eq(a,"--timeout")) timeout=number(argv[i],0,MAX_IDLE);
            else if (cmd && eq(cmd,"init")) setting(&s,a,argv[i]);
            else fail("unexpected option: %s",a);
        } else if (!cmd) cmd=a;
        else if (file || !*a) fail("select one database");
        else file=a;
    }
    if (!cmd) { usage(); return 1; }
    if (!eq(cmd,"init") && !eq(cmd,"open") && !eq(cmd,"lock"))
        fail("use pass init, pass open or pass lock. Run entry commands inside the TUI");
    char *path=database_path(file);
    if (eq(cmd,"lock")) lock_db(path);
    else if (eq(cmd,"init")) create(path,s);
    else {
        if (menu && timeout>=0) fail("set the timeout with pass open --timeout SEC");
        if (!menu && (!isatty(0) || !isatty(1))) fail("pass open requires an interactive terminal");
        return tui(path,timeout,menu);
    }
    free(path);
    return 0;
}
