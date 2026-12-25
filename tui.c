/* Vault operations run in short-lived children. The dashboard retains only
 * entry labels, group paths, settings and current input between commands. */
#include "pass.h"
#include <errno.h>
#include <locale.h>
#include <limits.h>
#include <ncursesw/curses.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>

#define NUM(a) ((int)(sizeof(a)/sizeof((a)[0])))
enum { COMMANDS, ENTRIES, ARGUMENTS };
enum { NORMAL=1, BRAND, ACCENT, SELECTED, MUTED, WARN, GOOD, BAR };
enum { LINE_CAP=8192 };
static const struct {
    char *name, *hint;
    bool entry;
} commands[NCOMMANDS]={
    [SHOW]         = {"show-entry", "View an entry and its secrets",true},
    [EDIT]         = {"edit-entry", "Open an entry in your editor",true},
    [EDIT_OTP]     = {"edit-entry-otp", "Set an entry's OTP seed",true},
    [MOVE_ENTRY]   = {"move-entry", "Move one entry to an existing or new group",true},
    [ADD]          = {"add-entry", "Create an entry. Leave the password blank to generate one.",false},
    [DELETE_ENTRY] = {"delete-entry", "Delete an entry after confirmation",true},
    [COPY_USER]    = {"copy-username", "Copy the username",true},
    [COPY_PASSWORD]= {"copy-password", "Copy the password",true},
    [OTP_CODE]     = {"copy-otp-code", "Copy the current one-time code",true},
    [COPY_URL]     = {"copy-url", "Copy the URL",true},
    [COPY_NOTES]   = {"copy-notes", "Copy the notes",true},
    [COPY_SEED]    = {"copy-otp-secret", "Copy the secret used to generate one-time codes",true},
    [QR]           = {"show-password-qr", "Display the password as a QR code",true},
    [GENERATE]     = {"generate-password", "Generate a password. Tab shows length and character options.",false},
    [REKEY]        = {"change-master-password", "Verify and replace your master password",false},
    [KDF_SETTINGS] = {"edit-kdf-settings", "Set Argon2d or Argon2id costs and GZip compression",false},
    [GROUPS]       = {"list-groups", "Browse groups and their entries",false},
    [RENAME_GROUP] = {"rename-group", "Rename a group in place",false},
    [MOVE_GROUP]   = {"move-group-entries", "Move all direct entries to another group",false},
    [DELETE_GROUP] = {"delete-group", "Permanently delete a group and everything in it",false},
    [LOCK]         = {"lock-vault", "Lock this vault and exit",false},
    [QUIT]         = {"close-without-locking", "Exit and keep the idle timer running",false},
    [HELP]         = {"help", "Keyboard and command reference",false}
};

/* Only generate-password takes options. Length is the sole numeric option. */
enum { LENGTH_OPTION=0 };
static const struct {
    const char *flag, *hint;
} options[]={
    [LENGTH_OPTION]={"--length","Password length from 1 to 4096"},
    {"--no-upper","Exclude uppercase letters"},
    {"--no-lower","Exclude lowercase letters"},
    {"--no-numbers","Exclude digits"},
    {"--no-symbols","Exclude symbols"}
};

static const char help_text[]=
    "Use arrows or Ctrl-H/J/K/L to navigate. Tab completes the highlighted item.\n"
    "Choose an action, then filter entries by title, username or group path.\n"
    "Use / to find an entry. Ctrl-S toggles title and group order on the dashboard.\n"
    "Ctrl-R reloads from disk. Esc goes back. Ctrl-U clears input.\n"
    "Ctrl-X locks and exits. Ctrl-D closes and keeps the unlock timer running.\n\n"
    "In add-entry, leave the password blank to generate one. Press N to customize.\n"
    "In move-entry, Ctrl-N uses a typed group path even if a group matches.\n"
    "For password options, try generate-password 32 --no-symbols.\n"
    "Never type secrets into the command bar.\n\n";

typedef struct { char *id, *group; } Row;
typedef struct { char *path; int count; } Group;
typedef struct { char text[LINE_CAP]; size_t cursor; } Line;
typedef struct {
    const char *path;
    bool no_cache, done, expired, error;
    int menu, selected, stage, cmd, count, total, *matches;
    const char *query, *arg_start, *arg_hint;
    bool needs_value, choosing;
    Row *rows;
    Group *groups;
    int ngroups;
    bool by_title;
    VaultInfo info;
    Buf labels;
    Line line;
    char message[512];
    unsigned left;
    time_t checked, last_input;
} UI;

static volatile sig_atomic_t stopped;
static SCREEN *screen;
static bool colors;

static void stop_ui(int sig) { (void)sig; stopped=1; }
static void cleanup_ui(void)
{
    if (screen) {
        if (!isendwin()) {
            werase(stdscr);
            wrefresh(stdscr);
            endwin();
        }
        delscreen(screen);
        screen=NULL;
    }
}

static void notice(UI *u, bool error, const char *text)
{
    snprintf(u->message,sizeof u->message,"%s",text);
    u->error=error;
}

/* Only keyboard activity renews the idle timer. Paint and resize events
 * never fetch a key. A timed-out UI exits instead of reopening the vault. */
static bool live(UI *u, bool activity)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME,&ts)) syserr("session clock");
    time_t now=ts.tv_sec;
    if (u->done || stopped) return false;
    if (u->no_cache) {
        if (!u->last_input) u->last_input=now;
        if (now-u->last_input>=300) u->expired=true;
    } else if (u->checked!=now || (activity && u->last_input!=now)) {
        u->left=session_seconds(u->path,activity);
        u->expired=!u->left;
        u->checked=now;
    }
    if (activity) u->last_input=now;
    if (u->expired) u->done=true;
    return !u->done;
}

static int style(int role)
{
    /* Reversing blue/cyan on the default background makes the lettering
     * use the terminal's own background, without the bold palette shift. */
    if (role==SELECTED) return A_REVERSE;
    if (role==BAR || role==BRAND) return A_REVERSE | (colors?COLOR_PAIR(role):0);
    if (role==NORMAL || role==MUTED) return A_NORMAL;
    return colors?COLOR_PAIR(role):A_BOLD;
}

/* Render text as printable cells. Database content cannot inject terminal
 * control sequences. Decode by character so clipping never cuts UTF-8. */
static int draw(int y,int x,int width,int attr,const char *s)
{
    if (y<0 || y>=LINES || x<0 || x>=COLS || width<=0) return 0;
    if (width>COLS-x) width=COLS-x;
    int used=0;
    mbstate_t state={0};
    attrset(attr);
    move(y,x);
    while (*s) {
        wchar_t ch;
        size_t n=mbrtowc(&ch,s,MB_CUR_MAX,&state);
        if (n==(size_t)-1 || n==(size_t)-2) { ch=L'?'; n=1; state=(mbstate_t){0}; }
        if (!n) break;
        int cells=wcwidth(ch);
        if (cells<0 || !iswprint(ch)) { ch=L'?'; cells=1; }
        if (used+cells>width) break;
        addnwstr(&ch,1); used+=cells; s+=n;
    }
    return used;
}

static void band(int y,int x,int width,int role)
{
    if (y<0 || y>=LINES || x<0 || x>=COLS || width<=0) return;
    attrset(style(role));
    mvhline(y,x,' ',width>COLS-x?COLS-x:width);
}

static void header(const UI *u, const char *label)
{
    werase(stdscr);
    band(0,0,COLS,BAR);
    band(0,0,9,BRAND);
    draw(0,2,6,style(BRAND),"PASS");
    char timer[64];
    if (u->no_cache) snprintf(timer,sizeof timer,"NO CACHE");
    else snprintf(timer,sizeof timer,"UNLOCKED  %02u:%02u",u->left/60,u->left%60);
    int pos=COLS-(int)strlen(timer)-2;
    if (pos>10) draw(0,pos,COLS-pos,style(BAR),timer);
    const char *base=strrchr(u->path,'/');
    draw(0,11,pos-12,style(BAR),base?base+1:u->path);
    draw(2,2,COLS-4,style(ACCENT)|A_BOLD,label);
}

static void footer(const char *hint)
{
    band(LINES-1,0,COLS,BAR);
    draw(LINES-1,2,COLS-3,style(BAR),hint);
}

static void configure_terminal(void)
{
    raw(); nonl(); noecho(); keypad(stdscr,TRUE); wtimeout(stdscr,200);
    set_escdelay(35);
    /* Also accept cursor sequences emitted by terminals outside keypad mode. */
    define_key("\033[A",KEY_UP); define_key("\033[B",KEY_DOWN);
    define_key("\033[C",KEY_RIGHT); define_key("\033[D",KEY_LEFT);
}

#define SPECIAL(k) (0x110000+(k))
static int input_key(UI *u)
{
    wint_t c;
    int kind=get_wch(&c);
    if (kind==ERR) return -1;
    if (kind==KEY_CODE_YES && c==KEY_RESIZE) { clearok(stdscr,TRUE); return -1; }
    if (c==24) { lock_db(u->path); u->done=true; return -1; }
    if (c==3) return 27;
    if (c==4) { u->done=true; return -1; }
    if (!live(u,true)) return -1;
    /* Raw input preserves CR for Enter and LF for Ctrl-J. */
    if (kind==OK) {
        if (c==8) return SPECIAL(KEY_LEFT);
        if (c==10) return SPECIAL(KEY_DOWN);
        if (c==11) return SPECIAL(KEY_UP);
        if (c==12) return SPECIAL(KEY_RIGHT);
    }
    /* Separate function keys from Unicode code points. */
    return kind==KEY_CODE_YES ? SPECIAL((int)c) : (int)c;
}

static bool enter(int key) { return key=='\n' || key=='\r' || key==SPECIAL(KEY_ENTER); }
static size_t prior(const char *s,size_t p)
{
    if (p) do --p; while (p && (s[p]&0xc0)==0x80);
    return p;
}
static size_t next(const char *s,size_t p)
{
    if (s[p]) do ++p; while ((s[p]&0xc0)==0x80);
    return p;
}

static bool change(Line *l,int key)
{
    char *s=l->text;
    size_t len=strlen(s), p=l->cursor;
    if (key==SPECIAL(KEY_LEFT)) l->cursor=prior(s,p);
    else if (key==SPECIAL(KEY_RIGHT)) l->cursor=next(s,p);
    else if (key==SPECIAL(KEY_HOME) || key==1) l->cursor=0;
    else if (key==SPECIAL(KEY_END) || key==5) l->cursor=len;
    else if (key==21) { explicit_bzero(l,sizeof *l); return true; }
    else if (key==127 || key==8 || key==SPECIAL(KEY_BACKSPACE)) {
        if (!p) return false;
        l->cursor=prior(s,p);
        memmove(s+l->cursor,s+p,len-p+1);
        return true;
    } else if (key==SPECIAL(KEY_DC)) {
        size_t q=next(s,p);
        memmove(s+p,s+q,len-q+1);
        return true;
    } else if (key>=32 && key<=0x10ffff && iswprint(key)) {
        char bytes[MB_LEN_MAX];
        mbstate_t st={0};
        size_t n=wcrtomb(bytes,(wchar_t)key,&st);
        if (n==(size_t)-1 || n>=sizeof l->text-len) { beep(); return false; }
        memmove(s+p+n,s+p,len-p+1); memcpy(s+p,bytes,n);
        l->cursor+=n;
        return true;
    }
    return false;
}

static void line_view(int y,int x,int width,const Line *l,const char *placeholder)
{
    if (width<2 || y<0 || y>=LINES) return;
    size_t start=l->cursor;
    int before=0;
    while (start) {
        size_t q=prior(l->text,start);
        wchar_t ch;
        int cells=mbtowc(&ch,l->text+q,MB_CUR_MAX)>0?wcwidth(ch):1;
        if (cells<0) cells=1;
        if (before+cells>=width) break;
        before+=cells; start=q;
    }
    if (!*l->text) draw(y,x,width,style(MUTED),placeholder);
    else draw(y,x,width,style(NORMAL)|A_BOLD,l->text+start);
    move(y,x+before);
}

static int order(const char *a,const char *b)
{
    int cmp=strcasecmp(a,b);
    return cmp?cmp:strcmp(a,b);
}

static int compare_ids(const void *a,const void *b)
{
    const Row *x=a,*y=b;
    return order(x->id,y->id);
}

/* Equal paths may be distinct imported groups. Break ties by their positions
 * inside the same labels buffer to keep each group's members contiguous. */
static int group_order(const char *a,const char *b)
{
    if (a==b) return 0;
    int cmp=order(a,b);
    return cmp?cmp:(a<b?-1:1);
}

static int by_group(const void *a,const void *b)
{
    const Row *x=a,*y=b;
    int cmp=group_order(x->group,y->group);
    return cmp?cmp:compare_ids(x,y);
}

static int compare_groups(const void *a,const void *b)
{
    const Group *x=a,*y=b;
    return group_order(x->path,y->path);
}

static void sort_rows(UI *u)
{
    qsort(u->rows,u->total,sizeof *u->rows,u->menu || u->by_title?compare_ids:by_group);
}

static void drop_labels(UI *u)
{
    free(u->rows); free(u->groups); free(u->matches); release(&u->labels);
    u->rows=NULL; u->groups=NULL; u->matches=NULL; u->total=u->ngroups=0;
    u->info=(VaultInfo){0};
}

static void index_labels(UI *u,Buf labels)
{
    drop_labels(u);
    u->labels=labels;
    size_t offset=0;
    if (!u->menu && labels.n) {
        offset=sizeof u->info;
        if (labels.n<offset) fail("incomplete vault settings");
        memcpy(&u->info,labels.p,offset);
    }
    int n=1;
    for (size_t i=offset;i<labels.n;i++) if (labels.p[i]=='\n') n++;
    u->rows=alloc((size_t)n*sizeof *u->rows);
    u->groups=alloc((size_t)n*sizeof *u->groups);
    u->matches=alloc((size_t)(n+NCOMMANDS)*sizeof *u->matches);
    char *rest=labels.p?(char *)labels.p+offset:NULL, *id;
    Group *group=NULL;
    while ((id=strsep(&rest,"\n"))) if (*id) {
        if (u->menu) {
            char *flags=strrchr(id,'\t');
            if (!flags) fail("invalid menu data");
            *flags=0;
            char *uuid=strrchr(id,'\t');
            if (!uuid) fail("invalid menu data");
            *uuid=0;
        } else if (*id=='G') {
            group=&u->groups[u->ngroups++];
            group->path=id+1;
            continue;
        } else {
            if (!group || *id!='E') fail("invalid group data");
            id++;
            group->count++;
        }
        u->rows[u->total++]=(Row){id,group?group->path:NULL};
    }
    qsort(u->groups,u->ngroups,sizeof *u->groups,compare_groups);
    sort_rows(u);
    u->selected=0;
}

static void rewind_fd(int fd)
{
    if (lseek(fd,0,SEEK_SET)<0) syserr("rewind command data");
}

static void busy(UI *u,const char *detail);
static bool confirm_generation(UI *u,Generation *gen);
static bool confirm(UI *u,const char *heading,const char *item,const char *question);

static bool execute(UI *u,Task *task,bool editor,Buf *output,Generation *gen)
{
    int out=-1, err=-1;
    if (editor) {
        def_prog_mode(); endwin();
    } else {
        out=memfd_create("pass-output",MFD_CLOEXEC);
        err=memfd_create("pass-log",MFD_CLOEXEC);
        if (out<0 || err<0) syserr("command output");
    }
    /* A child may request password generation or group removal before saving. */
    bool cleanup=task->cmd==MOVE_ENTRY;
    bool interactive=gen || cleanup || task->cmd==DELETE_GROUP;
    int dialog[2]={-1,-1};
    if (interactive && socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,dialog))
        syserr("confirmation dialog");
    fflush(NULL);
    pid_t pid=fork();
    if (pid<0) syserr("start command");
    if (!pid) {
        screen=NULL; /* Never let a child restore its parent's terminal. */
        signal(SIGINT,SIG_DFL); signal(SIGHUP,SIG_DFL); signal(SIGTERM,SIG_DFL);
        if (!editor && (dup2(out,1)<0 || dup2(err,2)<0)) _exit(126);
        if (interactive) { close(dialog[0]); task->dialog=dialog[1]; }
        vault(u->path,task);
        exit(0);
    }
    bool declined=false;
    if (interactive) {
        close(dialog[1]);
        char request[DIALOG_CAP]={0};
        ssize_t received;
        do received=read(dialog[0],request,sizeof request-1); while (received<0 && errno==EINTR && !stopped);
        u->checked=0;
        if (gen && received==1 && *request=='G' && confirm_generation(u,gen)) {
            ssize_t sent=send(dialog[0],gen,sizeof *gen,MSG_NOSIGNAL);
            if (sent!=sizeof *gen) notice(u,true,"Could not confirm password settings.");
        } else if (!gen && received>0) {
            bool yes=confirm(u,cleanup?"EMPTY GROUP":"DELETE GROUP",request,
                             cleanup?"Delete the empty group? N keeps it.":"Delete this group and all contents?");
            declined=!cleanup && !yes;
            if (live(u,false)) {
                if (!declined) busy(u,NULL);
                char reply=yes?'Y':'N';
                if (send(dialog[0],&reply,1,MSG_NOSIGNAL)!=1) notice(u,true,"Group confirmation failed.");
            }
        }
        close(dialog[0]);
    }
    int status;
    while (waitpid(pid,&status,0)<0) if (errno!=EINTR) syserr("command");
    bool ok=WIFEXITED(status) && WEXITSTATUS(status)==0;
    if (editor) {
        reset_prog_mode(); configure_terminal(); clearok(stdscr,TRUE);
        if (!ok) notice(u,true,"Editor cancelled or failed. No changes saved.");
    } else {
        if (ok && output) {
            rewind_fd(out); *output=read_fd(out,LIMIT);
        }
        if (!ok) {
            rewind_fd(err);
            Buf b=read_fd(err,INPUT_LIMIT);
            while (b.n && b.p[b.n-1]=='\n') b.p[--b.n]=0;
            char *last=strrchr((char *)b.p,'\n');
            notice(u,true,b.n?(last?last+1:(char *)b.p):"Command failed");
            release(&b);
        }
        close(out); close(err);
    }
    u->checked=0;
    if (declined && ok) { notice(u,false,"Group deletion cancelled."); return false; }
    return ok;
}

static bool load_labels(UI *u,bool initial,int timeout)
{
    Buf out={0};
    Task task={.cmd=u->menu?MENU_LIST:initial?OPEN_VAULT:u->no_cache?SHOW:RELOAD,.timeout=timeout};
    bool ok=execute(u,&task,false,&out,NULL);
    if (ok) index_labels(u,out);
    return ok;
}

static int command_id(const char *text,size_t n)
{
    if (!n) return -1;
    for (int i=0;i<NCOMMANDS;i++)
        if (n==strlen(commands[i].name) && !strncasecmp(text,commands[i].name,n)) return i;
    static const struct { const char *name; Command command; } shortcuts[]={
        {"add",ADD}, {"edit-otp",EDIT_OTP},
        {"show",SHOW}, {"edit",EDIT}, {"delete",DELETE_ENTRY}, {"qr",QR}, {"otp",OTP_CODE},
        {"generate",GENERATE}, {"gen",GENERATE}, {"rekey",REKEY}, {"kdf",KDF_SETTINGS},
        {"groups",GROUPS}, {"move-group",MOVE_GROUP}, {"lock",LOCK}, {"close",QUIT},
        {"quit",QUIT}, {"exit",QUIT}
    };
    for (int i=0;i<NUM(shortcuts);i++)
        if (n==strlen(shortcuts[i].name) && !strncasecmp(text,shortcuts[i].name,n))
            return shortcuts[i].command;
    return -1;
}

/* Validate the settings when the command runs. */
static void argument_choices(UI *u)
{
    const char *word=u->query;
    bool pending=false, used[NUM(options)]={0};
    u->arg_hint=NULL;
    while (true) {
        while (*word==' ') word++;
        const char *end=strchr(word,' ');
        if (!end) break;
        size_t len=end-word;
        if (pending) pending=false;
        else if (strspn(word,"0123456789")==len) used[LENGTH_OPTION]=true;
        else for (int i=0;i<NUM(options);i++) {
            if (len==strlen(options[i].flag) && !strncmp(word,options[i].flag,len)) {
                used[i]=true;
                pending=i==LENGTH_OPTION;
                break;
            }
        }
        word=end+1;
    }
    u->arg_start=word;
    size_t n=strlen(word);
    if (pending) {
        u->arg_hint=options[LENGTH_OPTION].hint;
        u->needs_value=!n;
    } else {
        u->needs_value=(*word=='-');
        for (int i=0;i<NUM(options);i++) {
            if (used[i] || strncmp(options[i].flag,word,n)) continue;
            u->matches[u->count++]=i;
            if (i!=LENGTH_OPTION && !strcmp(options[i].flag,word)) u->needs_value=false;
        }
    }
}

static void match(UI *u)
{
    const char *line=u->line.text, *space=strchr(line,' ');
    u->choosing=u->needs_value=false; u->cmd=-1; u->query=line; u->count=0; u->stage=COMMANDS;
    if (*line=='/') {
        u->cmd=SHOW; u->stage=ENTRIES; u->query=line+1;
    } else if (space) {
        int op=command_id(line,space-line);
        if (op>=0) {
            u->cmd=op; u->query=space+1;
            u->stage=commands[op].entry?ENTRIES:ARGUMENTS;
        }
    }
    size_t n=strlen(u->query);
    if (u->stage==COMMANDS) {
        int exact=command_id(line,n);
        if (exact>=0) u->matches[u->count++]=exact;
        for (int i=0;i<NCOMMANDS;i++) {
            if (strncasecmp(commands[i].name,line,n)) continue;
            if (i!=exact) u->matches[u->count++]=i;
        }
    } else if (u->stage==ARGUMENTS && u->cmd==GENERATE) {
        argument_choices(u);
    } else if (u->stage==ENTRIES) {
        /* Rank exact identifiers first, then prefixes, then other matches. */
        for (int rank=0;rank<3;rank++) {
            for (int i=0;i<u->total;i++) {
                const char *id=u->rows[i].id;
                int r=!strcmp(id,u->query)?0:!strncasecmp(id,u->query,n)?1:2;
                if (r==rank && (r<2 || strcasestr(id,u->query) || strcasestr(u->rows[i].group,u->query))) u->matches[u->count++]=i;
            }
        }
    }
    if (u->selected>=u->count || u->selected<0) u->selected=0;
}

static int selected(const UI *u) { return u->count?u->matches[u->selected]:-1; }

static void set_line(UI *u,const char *value)
{
    if (strlen(value)>=sizeof u->line.text) {
        notice(u,true,"Too long to complete. Press Enter to use the selected entry.");
        return;
    }
    u->selected=0;
    explicit_bzero(&u->line,sizeof u->line);
    strcpy(u->line.text,value);
    u->line.cursor=strlen(value);
    match(u);
}

static void complete_line(UI *u)
{
    int idx=selected(u);
    if (idx<0) { beep(); return; }
    char *s;
    if (u->stage==COMMANDS)
        s=format("%s%s",commands[idx].name,commands[idx].entry || idx==GENERATE?" ":"");
    else if (u->stage==ARGUMENTS)
        s=format("%.*s%s ",(int)(u->arg_start-u->line.text),u->line.text,options[idx].flag);
    else
        s=format("%s %s",commands[u->cmd].name,u->rows[idx].id);
    set_line(u,s); wipe_text(s);
}

static void suggestion(int y,int x,int width,const char *text,bool active)
{
    int role=active?SELECTED:NORMAL;
    if (active) band(y,x,width,role);
    draw(y,x+1,1,style(role),active?">":" ");
    draw(y,x+3,width-4,style(role),text);
}

static int first_row(int focus,int count,int rows)
{
    if (count<=rows || focus<rows) return 0;
    return focus-rows+1;
}

static void dashboard(UI *u)
{
    header(u,"COMMAND");
    if (COLS<38 || LINES<12) {
        draw(4,1,COLS-2,style(WARN),"Resize to at least 38 x 12");
        footer("Ctrl-D close    Ctrl-X lock");
        curs_set(0); wrefresh(stdscr); return;
    }
    const bool split=COLS>=66;
    const bool focus=u->stage==ENTRIES;
    const int left=split?27:COLS-4, start=split?32:2;
    const int rows=LINES-10, idx=selected(u);
    int op=u->stage==COMMANDS?idx:u->cmd;
    const char *hint=op<0?"Type a command to filter the list":
        commands[op].hint;
    int nentries=focus?u->count:u->total;
    if (u->stage==ARGUMENTS && op==GENERATE) {
        if (u->arg_hint) hint=u->arg_hint;
        else if (idx>=0 && (u->needs_value || u->choosing)) hint=options[idx].hint;
        else hint="Enter to run   Tab to add a flag   Space after a value for more options";
    }
    if (focus && idx>=0) hint=u->rows[idx].group;
    if (u->stage==COMMANDS && !u->count) hint="No matching command. Try help.";
    if (focus && !u->count) hint=u->total?"No matching entry":"No entries yet. Use add-entry to create one.";
    if (u->message[0]) hint=u->message;
    draw(LINES-3,2,COLS-4,style(u->error?WARN:u->message[0]?GOOD:ACCENT),hint);
    attrset(style(MUTED));
    if (MB_CUR_MAX>1) {
        move(4,2);
        for (int i=0;i<COLS-4;i++) addwstr(L"─");
    } else mvhline(4,2,'-',COLS-4);
    if (!focus || split) {
        bool args=u->stage==ARGUMENTS && op==GENERATE;
        bool single=focus || (u->stage==ARGUMENTS && !args);
        int cursor=single?0:u->selected, count=single?1:u->count;
        int first=first_row(cursor,count,rows);
        draw(5,2,left,style(MUTED)|A_BOLD,args?"OPTIONS":"COMMANDS");
        for (int i=first;i<count && i-first<rows;i++) {
            int code=single?op:u->matches[i];
            const char *name=args?options[code].flag:commands[code].name;
            suggestion(6+i-first,2,left,name,i==cursor);
        }
        if (args && !count)
            draw(6,3,left-1,style(MUTED),u->needs_value?"Enter a value":"Enter to run");
    }
    if (split) {
        attrset(style(MUTED));
        if (MB_CUR_MAX>1) {
            for (int i=0;i<=rows;i++) mvaddwstr(5+i,30,L"│");
        } else mvvline(5,30,'|',rows+1);
    }
    if (focus || split) {
        char title[96];
        if (focus && nentries)
            snprintf(title,sizeof title,"ENTRIES   %d / %d",u->selected+1,nentries);
        else snprintf(title,sizeof title,"ENTRIES   %d   BY %s",nentries,u->by_title?"TITLE":"GROUP");
        draw(5,start,COLS-start-2,style(focus?ACCENT:MUTED)|A_BOLD,title);
        if (!nentries) {
            draw(6,start,COLS-start-2,style(MUTED),u->total?"No matches":"Empty vault");
            if (!u->total)
                draw(7,start,COLS-start-2,style(MUTED),"Type add-entry to create your first entry.");
        }
        int first=focus?first_row(u->selected,nentries,rows):0;
        for (int i=first;i<nentries && i-first<rows;i++) {
            Row row=u->rows[focus?u->matches[i]:i];
            char *label=format("%s  [%s]",row.id,row.group);
            suggestion(6+i-first,start,COLS-start-2,label,focus && u->selected==i);
            free(label);
        }
    }
    footer(COLS<54?"Ctrl-S sort  Enter run  Esc back":
           COLS<80?"Ctrl-S sort  Tab fill  Enter run  Esc back  ^D exit":
           "Ctrl+HJKL move  Ctrl-S sort  Tab fill  Enter run  Esc back  ^X lock  ^D close");
    draw(3,2,2,style(ACCENT)|A_BOLD,">");
    curs_set(1);
    line_view(3,4,COLS-6,&u->line,"Type a command, or / to find an entry");
    wrefresh(stdscr);
}

static void busy(UI *u,const char *detail)
{
    header(u,"WORKING");
    draw(4,2,COLS-4,style(NORMAL),"Running command...");
    if (detail) draw(6,2,COLS-4,style(ACCENT),detail);
    curs_set(0); wrefresh(stdscr);
}

/* Wrap long notes and passwords at character boundaries in the alternate
 * screen. No plaintext output is printed to the shell or put in history. */
static int render_body(const char *text,int offset,int rows,int width)
{
    int row=0,col=0;
    mbstate_t st={0};
    attrset(style(NORMAL));
    while (*text) {
        if (*text=='\n') { row++; col=0; text++; continue; }
        wchar_t c;
        size_t n=mbrtowc(&c,text,MB_CUR_MAX,&st);
        if (n==(size_t)-1 || n==(size_t)-2 || !n) { c='?'; n=1; st=(mbstate_t){0}; }
        text+=n;
        int w=wcwidth(c);
        if (w<0 || !iswprint(c)) { c=L'?'; w=1; }
        if (col+w>width) { row++; col=0; }
        if (row>=offset && row<offset+rows)
            mvaddnwstr(4+row-offset,2+col,&c,1);
        col+=w;
    }
    return row+(col>0);
}

static void view(UI *u,const char *title,const char *text)
{
    int offset=0;
    curs_set(0);
    while (live(u,false)) {
        header(u,title);
        int rows=LINES>7?LINES-6:1;
        int lines=render_body(text,offset,rows,COLS>5?COLS-4:1);
        if (offset>0 && offset+rows>lines) { offset=lines>rows?lines-rows:0; continue; }
        footer("Up/Down scroll    PgUp/PgDn page    Enter or Esc return    ^X lock");
        wrefresh(stdscr);
        int k=input_key(u);
        if (k==27 || k=='q' || enter(k)) break;
        if (k==SPECIAL(KEY_UP) && offset) offset--;
        if (k==SPECIAL(KEY_DOWN) && offset+rows<lines) offset++;
        if (k==SPECIAL(KEY_NPAGE) && offset+rows<lines) offset+=rows;
        if (k==SPECIAL(KEY_PPAGE)) offset=offset>rows?offset-rows:0;
    }
    werase(stdscr); wrefresh(stdscr);
}

static bool confirm(UI *u,const char *heading,const char *item,const char *question)
{
    int offset=0;
    while (live(u,false)) {
        header(u,heading);
        int rows=LINES>8?LINES-8:1;
        int count=render_body(item,offset,rows,COLS>5?COLS-4:1);
        draw(LINES-3,2,COLS-4,style(WARN)|A_BOLD,question);
        footer(count>rows?"Up/Down scroll   Y confirm   Esc cancel":"Y confirm    N or Esc cancel");
        curs_set(0); wrefresh(stdscr);
        int key=input_key(u);
        if (key=='y' || key=='Y') return true;
        if (key=='n' || key=='N' || key==27 || enter(key)) return false;
        if (key==SPECIAL(KEY_UP) && offset) offset--;
        if (key==SPECIAL(KEY_DOWN) && offset+rows<count) offset++;
    }
    return false;
}

/* Group operations use canonical paths from the last verified vault read. */
static void browse_groups(UI *u)
{
    Buf body={0};
    if (u->by_title) qsort(u->rows,u->total,sizeof *u->rows,by_group);
    int j=0;
    for (int i=0;i<u->ngroups;i++) {
        Group g=u->groups[i];
        char *line=format("%s  (%d)\n",g.path,g.count);
        append(&body,line,strlen(line));
        free(line);
        for (int n=0;n<g.count;n++,j++) {
            append(&body,"    ",4);
            append(&body,u->rows[j].id,strlen(u->rows[j].id));
            append(&body,"\n",1);
        }
    }
    if (u->by_title) sort_rows(u);
    view(u,"GROUPS  /  DIRECT ENTRIES",(char *)body.p);
    release(&body);
}

/* The highlighted existing path is the default. Add and move also accept
 * new paths, with Ctrl-N to create a partial match rather than select it. */
static Group *pick_group(UI *u,Command op,const char *source,Line *line)
{
    bool add=op==ADD, destination=add || source;
    const char *title=add?"SELECT GROUP FOR NEW ENTRY":
        op==MOVE_ENTRY?"SELECT GROUP TO MOVE ENTRY INTO":
        op==RENAME_GROUP?"SELECT GROUP TO RENAME":
        op==DELETE_GROUP?"SELECT GROUP TO DELETE":
        source?"SELECT GROUP TO MOVE ENTRIES INTO":"SELECT GROUP TO MOVE ENTRIES FROM";
    int preferred=0;
    if (add) for (int i=1;i<u->ngroups;i++)
        if (u->groups[i].count>u->groups[preferred].count) preferred=i;
    int selected=preferred;
    while (live(u,false)) {
        int count=0;
        /* Prefer an exact path, then an exact group name, over substrings. */
        for (int rank=0;rank<3;rank++) for (int i=0;i<u->ngroups;i++) {
            const char *path=u->groups[i].path, *slash=strrchr(path,'/');
            int r=!strcmp(path,line->text)?0:slash && !strcmp(slash+1,line->text)?1:2;
            if (rank==r && (r<2 || strcasestr(path,line->text))) u->matches[count++]=i;
        }
        if (selected>=count || selected<0) selected=0;
        Group *g=count?&u->groups[u->matches[selected]]:NULL;
        header(u,title);
        if (source) {
            draw(3,2,6,style(ACCENT),"From");
            draw(3,8,COLS-10,style(NORMAL),source);
        } else draw(3,2,COLS-4,style(ACCENT),add?"Default is the group with the most entries.":
            "The count excludes entries in subgroups.");
        int rows=LINES>9?LINES-8:1, first=first_row(selected,count,rows);
        for (int i=first;i<count && i<first+rows;i++) {
            Group candidate=u->groups[u->matches[i]];
            char *label=format("%s  (%d)",candidate.path,candidate.count);
            suggestion(6+i-first,2,COLS-4,label,i==selected);
            free(label);
        }
        if (!count) draw(6,2,COLS-4,style(ACCENT),destination?"Enter to create this group":"No matching group");
        footer(destination?"Enter select   Tab fill   Ctrl-N new path   Esc cancel":
                           "Enter select   Up/Down move   Esc cancel");
        curs_set(1);
        line_view(4,2,COLS-4,line,destination?"Filter or type a new path":"Filter groups");
        wrefresh(stdscr);
        int k=input_key(u);
        if (k<0) continue;
        if (k==27) break;
        if (destination && *line->text && (k==14 || (!g && enter(k)))) return NULL;
        if (enter(k) && !destination && g) return g;
        if ((k=='\t' || enter(k)) && g) {
            if (strlen(g->path)>=sizeof line->text) { beep(); continue; }
            strcpy(line->text,g->path);
            line->cursor=strlen(line->text);
            if (enter(k)) return g;
            selected=0;
        } else if (count && (k==SPECIAL(KEY_DOWN) || k==SPECIAL(KEY_UP))) {
            int step=k==SPECIAL(KEY_DOWN)?1:-1;
            selected=(selected+step+count)%count;
        } else if (change(line,k)) selected=*line->text?0:preferred;
    }
    line->text[0]=0;
    return NULL;
}

static bool group_operation(UI *u,Task *task,Line *dest)
{
    bool moving=task->cmd==MOVE_GROUP;
    Line query={0};
    Group *group=pick_group(u,task->cmd,NULL,&query);
    if (!group) return false;
    if (moving && !group->count) { notice(u,true,"This group has no direct entries."); return false; }
    task->source=group->path;
    if (task->cmd==DELETE_GROUP) {
        if (strchr(group->path,'/')) return true;
        notice(u,true,"The top-level group cannot be deleted.");
        return false;
    }
    if (moving) {
        pick_group(u,task->cmd,group->path,dest);
        if (!*dest->text) return false;
    } else {
        while (live(u,false)) {
            header(u,"ENTER A NEW GROUP NAME");
            draw(4,2,COLS-4,style(NORMAL),group->path);
            footer("Enter review    Esc cancel");
            curs_set(1);
            line_view(6,2,COLS-4,dest,"New name (one component)");
            wrefresh(stdscr);
            int k=input_key(u);
            if (k<0) continue;
            if (k==27) return false;
            if (enter(k) && *dest->text && !strchr(dest->text,'/')) break;
            if (k=='/' || enter(k)) { beep(); continue; }
            change(dest,k);
        }
    }
    task->destination=dest->text;
    char *summary=moving?format("Move %d direct entr%s from %s\nTo %s\nSubgroups stay in place.",
          group->count,group->count==1?"y":"ies",group->path,dest->text)
          :format("Rename %s\nNew name: %s",group->path,dest->text);
    bool ok=confirm(u,moving?"MOVE GROUP ENTRIES":"RENAME GROUP",summary,"Save this change?");
    free(summary);
    return ok;
}

static void cost_fields(Line fields[3],Kdf k)
{
    unsigned values[]={k.memory,(unsigned)k.iterations,k.lanes};
    for (int i=0;i<3;i++)
        fields[i].cursor=snprintf(fields[i].text,sizeof fields[i].text,"%u",values[i]);
}

static bool kdf_panel(UI *u,Task *task)
{
    static const char *names[]={"Algorithm","Memory (KiB)","Iterations","Parallelism","GZip"};
    static const char *types[]={"","Argon2d","Argon2id","AES-KDF"};
    Kdf original=u->info.kdf,k=original;
    bool gzip=u->info.gzip,replace=true;
    Line fields[3]={0};
    cost_fields(fields,k);
    int row=0;
    const char *error=NULL;
    while (live(u,false)) {
        bool aes=k.type==AES_KDF;
        header(u,"KDF SETTINGS");
        char algorithm[48];
        if (aes) snprintf(algorithm,sizeof algorithm,"AES-KDF (imported)");
        else snprintf(algorithm,sizeof algorithm,"%s v1.%d",types[k.type],k.version==0x13?3:0);
        for (int i=0;i<5;i++) {
            draw(4+i,2,18,style(i==row?ACCENT:NORMAL),names[i]);
            const char *v=i==0?algorithm:i==4?(gzip?"on":"off"):
                aes && i!=2?"-":fields[i-1].text;
            draw(4+i,20,COLS-22,style(i==row?SELECTED:NORMAL),v);
        }
        const char *hint=row==0?"Left/Right or Space selects Argon2d or Argon2id":
            row==4?"Space toggles compression":row==1?"65536 KiB = 64 MiB":"Type a number to replace the value";
        draw(9,2,COLS-4,style(error?WARN:ACCENT),error?error:hint);
        footer("Tab move   Enter review   Esc cancel");
        bool numeric=row>0 && row<4;
        curs_set(numeric);
        if (numeric) move(4+row,20+(int)fields[row-1].cursor);
        wrefresh(stdscr);
        int key=input_key(u);
        if (key<0) continue;
        if (key==27) return false;
        error=NULL;
        if (key=='\t' || key==SPECIAL(KEY_DOWN) || key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_BTAB)) {
            int step=key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_BTAB)?-1:1;
            do row=(row+step+5)%5; while (aes && (row==1 || row==3));
            replace=true;
        } else if (!numeric && (key==' ' || key==SPECIAL(KEY_LEFT) || key==SPECIAL(KEY_RIGHT))) {
            if (row==4) gzip=!gzip;
            else {
                Algorithm type=k.type==ARGON_D?ARGON_ID:ARGON_D;
                Database defaults={0};
                set_kdf(&defaults,(Kdf){.type=type});
                k=type==original.type?original:defaults.kdf;
                cost_fields(fields,k);
            }
        } else if (enter(key) || key==19) {
            unsigned values[3];
            for (int i=0;i<3;i++) {
                unsigned long n=strtoul(fields[i].text,NULL,10);
                if ((!n && (!aes || i==1)) || n>1000000000) {
                    row=i+1; replace=true; error="Enter a positive number within range"; break;
                }
                values[i]=(unsigned)n;
            }
            if (error) continue;
            k.memory=values[0]; k.iterations=values[1]; k.lanes=values[2];
            error=kdf_error(&k);
            if (error) continue;
            if (k.type==original.type && k.memory==original.memory && k.iterations==original.iterations &&
                k.lanes==original.lanes && gzip==u->info.gzip) {
                notice(u,false,"Settings unchanged."); return false;
            }
            char cost[100];
            if (aes) snprintf(cost,sizeof cost,"%u rounds",(unsigned)k.iterations);
            else snprintf(cost,sizeof cost,"%u KiB   %u iterations   %u lanes",
                          k.memory,(unsigned)k.iterations,k.lanes);
            char *summary=format("%s   %s\nGZip %s. The master password stays the same.",
                                 algorithm,cost,gzip?"on":"off");
            bool ok=confirm(u,"SAVE KDF SETTINGS",summary,"Apply these settings?");
            free(summary);
            if (!ok) return false;
            task->kdf=k; task->gzip=gzip;
            return true;
        } else if (numeric) {
            Line *line=&fields[row-1];
            if (key>='0' && key<='9') {
                if (replace) *line=(Line){0};
                if (strlen(line->text)>=10) { beep(); continue; }
            } else if (key>=32 && key<0x110000 && key!=127) continue;
            change(line,key);
            replace=false;
        }
    }
    return false;
}

/* Esc returns to the question without applying changes. */
static void generator_panel(UI *u,Generation *gen)
{
    const char *groups[]={"Uppercase    A-Z","Lowercase    a-z","Numbers      0-9","Symbols      !@#"};
    Line length={0};
    length.cursor=(size_t)snprintf(length.text,sizeof length.text,"%u",gen->length);
    unsigned mask=gen->mask;
    int row=0;
    bool replace=true;
    const char *error=NULL;
    while (live(u,false)) {
        header(u,"PASSWORD SETTINGS");
        draw(4,3,12,style(NORMAL),row==0?"> Length":"  Length");
        draw(4,15,6,style(row==0?SELECTED:NORMAL),length.text);
        for (int i=0;i<4;i++) {
            char item[40];
            snprintf(item,sizeof item,"[%c] %s",(mask & (1u<<i))?'x':' ',groups[i]);
            suggestion(5+i,2,COLS-4,item,row==i+1);
        }
        draw(9,2,COLS-4,style(error?WARN:NORMAL),error?error:
             row?"Space toggles the selected group":"Type a length or move to a group");
        footer(COLS<60?"Tab move  Space toggle  Enter OK":
               "Up/Down move   Space toggle   Enter review   Esc back");
        curs_set(row==0);
        if (!row) move(4,15+(int)length.cursor);
        wrefresh(stdscr);
        int key=input_key(u);
        if (key<0) continue;
        if (key==27) return;
        error=NULL;
        if (key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_BTAB)) row=(row+4)%5;
        else if (key==SPECIAL(KEY_DOWN) || key=='\t') row=(row+1)%5;
        else if (enter(key) || key==19) {
            char *args[]={length.text};
            Generation trial;
            error=parse_generation(&trial,1,args);
            if (error) { row=0; replace=true; continue; }
            *gen=(Generation){trial.length,mask};
            return;
        } else if (row && (key==' ' || key==SPECIAL(KEY_LEFT) || key==SPECIAL(KEY_RIGHT))) {
            unsigned bit=1u<<(row-1);
            if (mask==bit) error="Keep at least one character group";
            else mask^=bit;
        } else if (!row) {
            if (key>='0' && key<='9') {
                if (replace) length=(Line){0};
                if (strlen(length.text)>=4) { error="Length must be 1 to 4096"; continue; }
            } else if (key>=32 && key<0x110000 && key!=127) continue;
            replace=false;
            change(&length,key);
        }
    }
}

static bool confirm_generation(UI *u,Generation *gen)
{
    while (live(u,false)) {
        header(u,"GENERATE PASSWORD");
        char summary[160];
        generation_summary(*gen,summary);
        int width=COLS-4, row=4;
        if (width>=34 && LINES>=12) {
            char *p=summary;
            while ((int)strlen(p)>width) {
                int end=width;
                while (end && p[end]!=' ') end--;
                if (!end) break;
                p[end]=0;
                draw(row++,2,width,style(NORMAL),p);
                p+=end+1;
            }
            draw(row,2,width,style(NORMAL),p);
            draw(row+2,2,width,style(NORMAL)|A_BOLD,"Is that OK? [Y/n]");
        } else draw(4,1,COLS-2,style(WARN),"Resize to at least 38 x 12");
        footer(COLS<56?"Y accept   N change   Esc cancel":
               "Y or Enter accept    N change settings    Esc cancel");
        curs_set(0);
        wrefresh(stdscr);
        int key=input_key(u);
        if (key==27) return false;
        if (width<34 || LINES<12) continue;
        if (key=='n' || key=='N') generator_panel(u,gen);
        if (key=='y' || key=='Y' || enter(key)) {
            busy(u,"Complete the optional OTP prompt.");
            return true;
        }
    }
    return false;
}

static bool add_form(UI *u,Task *task)
{
    const char *names[]={"Title","Username","URL","Notes"};
    Line fields_in[4]={0};
    int field=0, notes=0;
    bool ready=false;
    Buf body={0};
    const char *reason=NULL;
    while (live(u,false)) {
        header(u,"ADD ENTRY");
        draw(3,2,10,style(NORMAL)|A_BOLD,"Group");
        draw(3,14,COLS-16,style(ACCENT),task->destination);
        for (int i=0;i<4;i++) {
            draw(4+i,2,10,style(i==field?ACCENT:MUTED)|A_BOLD,names[i]);
            if (i!=field) draw(4+i,14,COLS-16,style(NORMAL),fields_in[i].text);
        }
        char info[80];
        snprintf(info,sizeof info,"%d note line%s. Enter . alone to finish.",notes,notes==1?"":"s");
        draw(9,2,COLS-4,style(reason?WARN:ACCENT),reason?reason:
             field==3?info:"Leave the password blank to generate it.");
        footer("Enter next    Ctrl-S save    Esc cancel");
        curs_set(1);
        line_view(4+field,14,COLS-16,&fields_in[field],field?"Optional":"Required");
        wrefresh(stdscr);
        int key=input_key(u);
        if (key<0) continue;
        reason=NULL;
        if (key==27) break;
        if (key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_BTAB)) {
            if (field) field--;
            continue;
        }
        if (enter(key) || key=='\t' || key==19 || key==SPECIAL(KEY_DOWN)) {
            if (!fields_in[0].text[0]) { field=0; reason="A title is required."; continue; }
            if (key!=19 && field<3) { field++; continue; }
            char *line=fields_in[3].text;
            bool done=key==19 || !strcmp(line,".");
            if (!done || (key==19 && *line && strcmp(line,"."))) {
                if (body.n+strlen(line)+1>INPUT_LIMIT) { reason="Notes are too long."; continue; }
                append(&body,line,strlen(line)); append(&body,"\n",1);
                explicit_bzero(&fields_in[3],sizeof(Line)); notes++;
            }
            if (!done) continue;
            task->title=format("%s",fields_in[0].text);
            task->username=format("%s",fields_in[1].text);
            task->url=format("%s",fields_in[2].text);
            if (body.n) body.p[body.n-1]=0;
            task->notes=body.p?(char *)body.p:alloc(1);
            body=(Buf){0};
            ready=true; break;
        }
        change(&fields_in[field],key);
    }
    release(&body); explicit_bzero(fields_in,sizeof fields_in);
    return ready;
}

static bool reload(UI *u)
{
    if (!live(u,false)) return false;
    if (load_labels(u,false,0)) { match(u); return true; }
    index_labels(u,(Buf){0}); match(u);
    return false;
}

static void show_help(UI *u)
{
    Buf body={0};
    append(&body,help_text,strlen(help_text));
    for (int i=0;i<NCOMMANDS;i++) {
        char *row=format("%-23s %s\n",commands[i].name,commands[i].hint);
        append(&body,row,strlen(row));
        free(row);
    }
    view(u,"HELP",(char *)body.p);
    release(&body);
}

static void perform(UI *u,int op,char *id)
{
    Task task={.cmd=op,.id=id};
    char params[LINE_CAP], *args[16];
    int argc=0;
    Line destination={0};
    Generation gen={0};
    bool editor=false, mutation=false, display=false;
    Buf out={0};
    const char *success="Done";
    if (u->stage==ARGUMENTS && u->query[strspn(u->query," ")]) {
        if (op!=GENERATE) { notice(u,true,"This command takes no arguments."); return; }
        strcpy(params,u->query);
        char *rest=params, *token;
        while ((token=strsep(&rest," "))) {
            if (!*token) continue;
            if (argc>=NUM(args)) { notice(u,true,"Too many options"); return; }
            args[argc++]=token;
        }
    }
    if (op==MOVE_ENTRY || op==GROUPS || op==RENAME_GROUP || op==MOVE_GROUP || op==DELETE_GROUP || op==KDF_SETTINGS || op==ADD) {
        if (!u->ngroups) { notice(u,true,"Press Ctrl-R to reload the vault first."); return; }
        task.expected=&u->info;
    }
    switch (op) {
    case GROUPS: busy(u,NULL); browse_groups(u); return;
    case RENAME_GROUP: case MOVE_GROUP: case DELETE_GROUP:
        if (!group_operation(u,&task,&destination)) return;
        mutation=true;
        success=op==RENAME_GROUP?"Group renamed.":op==DELETE_GROUP?"Group deleted.":"Entries moved.";
        break;
    case KDF_SETTINGS:
        if (!kdf_panel(u,&task)) return;
        mutation=true; success="KDF settings saved."; break;
    case QUIT: u->done=true; return;
    case LOCK: busy(u,NULL); lock_db(u->path); u->done=true; return;
    case HELP: show_help(u); return;
    case MOVE_ENTRY: {
        const char *current=u->rows[selected(u)].group;
        char *from=format("%s  [%s]",id,current);
        pick_group(u,MOVE_ENTRY,from,&destination);
        free(from);
        if (!*destination.text) return;
        if (!strcmp(current,destination.text)) { notice(u,false,"Entry already in this group."); return; }
        task.destination=destination.text;
        mutation=true; success="Entry moved.";
        break;
    }
    case GENERATE: case ADD: {
        const char *error=parse_generation(&gen,argc,args);
        if (error) { notice(u,true,error); return; }
        if (op==GENERATE) {
            busy(u,NULL);
            char *password=generate(gen);
            view(u,"GENERATED PASSWORD",password);
            wipe_text(password);
            return;
        }
        pick_group(u,ADD,NULL,&destination);
        task.destination=destination.text;
        if (!*task.destination || !add_form(u,&task)) { notice(u,false,"Add cancelled."); return; }
        mutation=true; success="Entry added."; break;
    }
    case DELETE_ENTRY:
        if (!confirm(u,"DELETE ENTRY",id,"Permanently delete this entry?")) { notice(u,false,"Deletion cancelled."); return; }
        mutation=true; success="Entry deleted."; break;
    case EDIT: editor=true; mutation=true; success="Editor closed."; break;
    case EDIT_OTP: mutation=true; success="OTP prompt finished."; break;
    case COPY_USER: case COPY_PASSWORD: case COPY_URL: case COPY_NOTES:
    case COPY_SEED: case OTP_CODE: success="Copied. Clipboard cleanup scheduled in 30 seconds."; break;
    case REKEY: mutation=true; success="Master password changed."; break;
    case SHOW: case QR: display=true; break;
    }
    busy(u,op==ADD?"Enter a password or leave it blank to generate one.":op==REKEY?"Complete the master password prompts.":
         op==KDF_SETTINGS?"Verify your current master password.":
         editor?"Opening your editor...":NULL);
    bool ok=execute(u,&task,editor,display?&out:NULL,op==ADD?&gen:NULL);
    wipe_text(task.title); wipe_text(task.username); wipe_text(task.url); wipe_text(task.notes);
    if (ok && live(u,false)) {
        if (display) {
            view(u,op==QR?"PASSWORD QR":"ENTRY  /  SECRETS VISIBLE",
                 (char *)out.p);
        } else {
            notice(u,false,success);
            if (mutation) {
                if (!u->no_cache) {
                    busy(u,"Refreshing entries...");
                    reload(u);
                }
                else {
                    index_labels(u,(Buf){0});
                    notice(u,false,"Cache disabled. Ctrl-R to unlock and reload entries.");
                }
            }
        }
    }
    release(&out);
}

static void accept_selection(UI *u)
{
    int idx=selected(u), op=u->cmd;
    char *id=NULL;
    if (u->stage!=ARGUMENTS && idx<0) { beep(); return; }
    if (u->stage==ARGUMENTS && (u->needs_value || u->choosing)) {
        if (idx<0) notice(u,true,u->arg_hint?u->arg_hint:"Check the option name or value.");
        else complete_line(u);
        return;
    }
    if (u->stage==COMMANDS) {
        op=idx;
        if (commands[op].entry) { complete_line(u); return; }
    } else if (u->stage==ENTRIES) id=u->rows[idx].id;
    if (op<0) return;
    u->message[0]=0; u->error=false;
    perform(u,op,id);
    set_line(u,"");
}

static void handle_key(UI *u,int key)
{
    if (key<0) return;
    if ((COLS<38 || LINES<12) && key!=27) return;
    u->message[0]=0; u->error=false;
    if (key==27 || key==3) {
        if (*u->line.text) set_line(u,"");
        else u->done=true;
    } else if (key==19) {
        /* A new sort order must not change the entry under the cursor. */
        int idx=selected(u);
        char *keep=u->stage==ENTRIES && idx>=0?u->rows[idx].id:NULL;
        u->by_title=!u->by_title;
        sort_rows(u);
        if (keep) {
            match(u);
            for (int i=0;i<u->count;i++)
                if (u->rows[u->matches[i]].id==keep) { u->selected=i; break; }
        }
        notice(u,false,u->by_title?"Sorted by title.":"Sorted by group.");
    } else if (key==18 || key==SPECIAL(KEY_F(5))) {
        busy(u,"Reloading entries...");
        if (reload(u)) notice(u,false,"Entry list refreshed.");
    } else if (key==SPECIAL(KEY_F(1)) || (!*u->line.text && key=='?')) {
        show_help(u);
    } else if (key==SPECIAL(KEY_RIGHT) && u->stage==COMMANDS &&
               u->line.cursor==strlen(u->line.text) && selected(u)>=0) {
        complete_line(u);
    } else if (key==SPECIAL(KEY_LEFT) && u->stage==ENTRIES &&
               !*u->query && u->line.cursor==strlen(u->line.text)) {
        int cmd=u->cmd;
        set_line(u,"");
        u->selected=cmd;
    } else if (enter(key)) accept_selection(u);
    else if (key=='\t') complete_line(u);
    else if (key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_DOWN) ||
             key==SPECIAL(KEY_NPAGE) || key==SPECIAL(KEY_PPAGE) || key==14 || key==16) {
        int step=key==SPECIAL(KEY_NPAGE) || key==SPECIAL(KEY_PPAGE)?LINES-10:1;
        if (step<1) step=1;
        if (key==SPECIAL(KEY_UP) || key==SPECIAL(KEY_PPAGE) || key==16) step=-step;
        if (u->stage==ARGUMENTS && u->count) u->choosing=true;
        u->selected+=step;
        if (u->selected<0) u->selected=u->count-1;
        if (u->selected>=u->count || u->selected<0) u->selected=0;
    } else if (change(&u->line,key)) {
        u->selected=0; match(u);
    }
}

static void palette(void)
{
    if (getenv("NO_COLOR") || !has_colors() || start_color()!=OK ||
        COLORS<8 || COLOR_PAIRS<=BAR || use_default_colors()!=OK) return;
    init_pair(BRAND,COLOR_CYAN,-1);
    init_pair(BAR,COLOR_BLUE,-1);
    init_pair(ACCENT,COLOR_CYAN,-1);
    init_pair(WARN,COLOR_YELLOW,-1);
    init_pair(GOOD,COLOR_GREEN,-1);
    colors=true;
}

/* Menu rows contain three NUL-separated strings: label, UUID and flags. */
static const char *after(const char *field) { return field+strlen(field)+1; }

static const char *pick_entry(UI *u)
{
    Buf list={0};
    for (int i=0;i<u->total;i++) {
        append(&list,u->rows[i].id,strlen(u->rows[i].id));
        append(&list,"\n",1);
    }
    char *selected_id=choose(u->menu==2,"Entry",15,(char *)list.p);
    release(&list);
    if (!selected_id) return NULL;
    const char *id=NULL;
    for (int i=0;i<u->total;i++) if (!strcmp(u->rows[i].id,selected_id)) {
        if (id) fail("ambiguous entry name");
        id=u->rows[i].id;
    }
    free(selected_id);
    return id;
}

static void launcher(UI *u)
{
    static const struct { char key; const char *label; Command cmd; } actions[]={
        {'u',"Copy username",COPY_USER}, {'p',"Copy password",COPY_PASSWORD},
        {'o',"Copy TOTP",OTP_CODE}, {'l',"Copy URL",COPY_URL}, {'n',"Copy notes",COPY_NOTES}
    };
    const char *setting=getenv("PASSMENU_REMEMBER");
    unsigned seconds=setting && *setting?number(setting,0,MAX_IDLE):60;
    if (!u->total) fail("no entries");
    char last[UUID_SIZE]={0};
    const char *id=NULL;
    if (seconds) last_entry(u->path,last);
    if (*last) for (int i=0;i<u->total;i++) if (!strcmp(after(u->rows[i].id),last)) {
        if (id) { id=NULL; break; } /* Ambiguous UUID. Ask the user. */
        id=u->rows[i].id;
    }
    if (!id && (*last || !seconds)) remember_entry(u->path,"",0);
    for (;;) {
        if (!id) id=pick_entry(u);
        if (!id) return;
        const char *uuid=after(id), *flags=after(uuid);
        Buf list={0};
        int count=0;
        for (int i=0;i<NUM(actions);i++) if (strchr(flags,actions[i].key)) {
            append(&list,actions[i].label,strlen(actions[i].label));
            append(&list,"\n",1);
            count++;
        }
        if (!count) fail("no fields to copy");
        char *action=choose(u->menu==2,"Action",count,(char *)list.p);
        release(&list);
        if (!action) {
            /* Escape goes back one level without changing the last copy. */
            id=NULL;
            continue;
        }
        for (int i=0;i<NUM(actions);i++) if (strchr(flags,actions[i].key) && !strcmp(actions[i].label,action)) {
            Task task={.cmd=actions[i].cmd,.id=id,.uuid=uuid};
            vault(u->path,&task);
            if (seconds) remember_entry(u->path,uuid,seconds);
            break;
        }
        free(action);
        return;
    }
}

int tui(const char *path,int timeout,int menu)
{
    setlocale(LC_CTYPE,"");
    UI u={.path=path,.menu=menu,.no_cache=timeout==0};
    if (!load_labels(&u,true,timeout)) fail("%s",u.message);
    if (menu) {
        launcher(&u);
        drop_labels(&u);
        return 0;
    }
    const char *term=getenv("TERM");
    screen=newterm(term && *term?term:"xterm",stdout,stdin);
    if (!screen) { drop_labels(&u); fail("cannot initialize terminal"); }
    if (atexit(cleanup_ui)) { cleanup_ui(); fail("cannot register terminal cleanup"); }
    configure_terminal(); palette();
    signal(SIGINT,stop_ui); signal(SIGHUP,stop_ui); signal(SIGTERM,stop_ui);
    match(&u);
    while (live(&u,false)) {
        dashboard(&u);
        handle_key(&u,input_key(&u));
    }
    cleanup_ui();
    drop_labels(&u);
    if (u.expired) fputs("Vault locked. Run pass open to unlock again.\n",stderr);
    explicit_bzero(&u,sizeof u);
    return 0;
}
