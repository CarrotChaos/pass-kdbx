#ifndef PASS_H
#define PASS_H
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <libxml/tree.h>
#include <sys/stat.h>

typedef unsigned char Byte;
typedef struct { Byte header[32], transformed[32]; } Derived;
typedef struct { Byte composite[32]; Derived derived; } Session;
typedef struct { Byte *p; size_t n, cap; } Buf;
typedef struct { Byte *p; size_t n; } Span;
enum { DIALOG_CAP = 8192, LIMIT = 256 * 1024 * 1024, INPUT_LIMIT = 1024 * 1024, MAX_IDLE = 604800 };
typedef enum { UNSET, ARGON_D, ARGON_ID, AES_KDF } Algorithm;
typedef struct {
    Algorithm type;
    uint32_t memory, lanes, version;
    uint64_t iterations;
} Kdf;
typedef struct {
    Kdf kdf;
    bool gzip, chacha;
    uint32_t version;
    Buf extra, binaries;
    xmlDoc *doc;
    xmlNode *root, *meta, *group;
    struct stat initial;
} Database;

_Noreturn void fail(const char *fmt, ...) __attribute__((format(printf,1,2)));
_Noreturn void syserr(const char *what);
char *format(const char *fmt, ...) __attribute__((format(printf,1,2)));
void *alloc(size_t n);
void wipe_text(char *s);
unsigned number(const char *s, unsigned low, unsigned high);
void random_bytes(void *dst, size_t len);
typedef struct { unsigned length, mask; } Generation;
typedef enum {
    SHOW, EDIT, EDIT_OTP, MOVE_ENTRY, ADD, DELETE_ENTRY,
    COPY_USER, COPY_PASSWORD, OTP_CODE, COPY_URL, COPY_NOTES, COPY_SEED,
    QR, GENERATE, REKEY, KDF_SETTINGS, GROUPS, RENAME_GROUP, MOVE_GROUP, DELETE_GROUP,
    LOCK, QUIT, HELP, NCOMMANDS,
    OPEN_VAULT, RELOAD, MENU_LIST
} Command;
/* Non-secret metadata sent to the dashboard with the entry list. */
typedef struct {
    Kdf kdf;
    bool gzip;
    ino_t inode;
    struct timespec changed;
} VaultInfo;
typedef struct {
    Command cmd;
    const VaultInfo *expected;
    const char *source, *destination;
    Kdf kdf;
    bool gzip;
    const char *id, *uuid;
    int timeout, dialog;
    char *title, *username, *url, *notes;
} Task;
const char *parse_generation(Generation *gen, int argc, char *const argv[]);
void generation_summary(Generation gen, char summary[160]);
char *generate(Generation gen);
void append(Buf *b, const void *p, size_t n);
void release(Buf *b);
Buf read_fd(int fd, size_t limit);
void write_all(int fd, const void *p, size_t n);
void commit(const char *path, Buf b, const struct stat *expected, bool create);
char *b64(const void *p, size_t n);
char *sibling(const char *name);

const char *kdf_error(const Kdf *k);
void set_kdf(Database *db, Kdf overrides);
bool unlock(Database *db, const char *path, Session *session);
void save(Database *db, const char *path, Session *session, bool create);
void protect_secrets(xmlNode *root);
void init_tree(Database *db);
void parse_tree(Database *db, Span xml);
void settings_changed(Database *db, bool password);
bool entries(Database *db,Task *task);
void vault(const char *path,Task *task);
char *choose(bool rofi,const char *prompt,int lines,const char *items);

char *database_path(const char *arg);
void select_db(const char *path);
unsigned idle_time(const char *path, int new_value);
bool cached(const char *path, Session *key);
void refresh_session(const char *path, Byte previous[32], const Derived *derived);
void lock_db(const char *path);
enum { UUID_SIZE=25 }; /* KDBX UUID, base64 with terminator */
void last_entry(const char *path, char uuid[UUID_SIZE]);
void remember_entry(const char *path, const char *uuid, unsigned seconds);
uint32_t session_seconds(const char *path, bool activity);
int tui(const char *path,int timeout,int menu);
void remember(const char *path, Session *session, unsigned timeout);
int agent_main(const char *name, unsigned timeout);
char *prompt(const char *msg);
char *edit_text(const char *text);
void clipboard(const char *text);
int clear_main(int backend);
void qr(const char *password);
void otp(const char *secret);
#endif
