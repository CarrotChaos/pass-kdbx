#include "pass.h"
#include <libxml/parser.h>
#include <libxml/chvalid.h>
#include <libxml/uri.h>
#include <endian.h>
#include <time.h>

static bool is(xmlNode *n, const char *tag)
{
    return n && n->type==XML_ELEMENT_NODE && xmlStrEqual(n->name,BAD_CAST tag);
}

static xmlNode *child(xmlNode *n, const char *tag)
{
    xmlNode *found=NULL;
    for (xmlNode *c=n?n->children:NULL;c;c=c->next) if (is(c,tag)) {
        if (found) fail("duplicate XML element %s",tag);
        found=c;
    }
    return found;
}

static void valid(const char *s)
{
    if (!xmlCheckUTF8(BAD_CAST s)) fail("expected UTF-8 text");
    while (*s) {
        int len=4;
        int cp=xmlGetUTF8Char(BAD_CAST s,&len);
        if (cp<0 || !xmlIsCharQ(cp)) fail("invalid XML character");
        s+=len;
    }
}

static void replace(xmlNode *n, const char *text)
{
    valid(text);
    xmlNodeSetContent(n,NULL);
    if (*text && !xmlAddChild(n,xmlNewText(BAD_CAST text))) fail("XML text allocation failed");
}

static xmlNode *add(xmlNode *parent, const char *name, const char *text)
{
    xmlNode *n=xmlNewChild(parent,NULL,BAD_CAST name,NULL);
    if (!n) fail("XML allocation failed");
    if (text) replace(n,text);
    return n;
}

static xmlNode *set(xmlNode *p, const char *name, const char *text)
{
    xmlNode *n=child(p,name);
    if (!n) return add(p,name,text);
    replace(n,text);
    return n;
}

static char *content(xmlNode *n)
{
    if (!n) return alloc(1);
    if (xmlChildElementCount(n)) fail("unsupported structured field");
    xmlChar *p=xmlNodeGetContent(n);
    if (!p) fail("XML string allocation failed");
    char *out=format("%s",p);
    explicit_bzero(p,xmlStrlen(p)); xmlFree(p);
    return out;
}

static char *timestamp(void)
{
    uint64_t t=htole64((uint64_t)time(NULL)+62135596800ULL);
    return b64(&t,8);
}

static void stamp(xmlNode *n, const char *name)
{
    char *t=timestamp();
    set(n,name,t);
    free(t);
}

void settings_changed(Database *db,bool password)
{
    stamp(db->meta,password?"MasterKeyChanged":"SettingsChanged");
}

static xmlNode *object(xmlNode *parent, const char *group_name)
{
    xmlNode *o=add(parent,group_name?"Group":"Entry",NULL);
    Byte raw[16]; random_bytes(raw,16);
    char *uuid=b64(raw,16);
    add(o,"UUID",uuid); free(uuid);
    if (group_name) add(o,"Name",group_name);
    add(o,"IconID",group_name?"48":"0");
    xmlNode *times=add(o,"Times",NULL);
    stamp(times,"CreationTime");
    stamp(times,"LastModificationTime");
    stamp(times,"LastAccessTime");
    stamp(times,"ExpiryTime");
    add(times,"Expires","False");
    add(times,"UsageCount","0");
    stamp(times,"LocationChanged");
    return o;
}

void init_tree(Database *db)
{
    db->version=0x40001;
    db->doc=xmlNewDoc(BAD_CAST "1.0");
    xmlNode *top=xmlNewNode(NULL,BAD_CAST "KeePassFile");
    if (!top || !db->doc) fail("XML allocation failed");
    xmlDocSetRootElement(db->doc,top);
    db->meta=add(top,"Meta",NULL);
    add(db->meta,"Generator","pass");
    add(db->meta,"DatabaseName","Passwords");
    stamp(db->meta,"DatabaseNameChanged"); stamp(db->meta,"SettingsChanged");
    settings_changed(db,true);
    xmlNode *mp=add(db->meta,"MemoryProtection",NULL);
    add(mp,"ProtectPassword","True");
    add(db->meta,"RecycleBinEnabled","False");
    db->root=add(top,"Root",NULL);
    db->group=object(db->root,"Root");
    add(db->root,"DeletedObjects",NULL);
}

void parse_tree(Database *db, Span xml)
{
    if (!xml.n || memchr(xml.p,0,xml.n) || memmem(xml.p,xml.n,"<!DOCTYPE",9))
        fail("unsupported XML encoding or DTD");
    db->doc=xmlReadMemory((char *)xml.p,xml.n,"database.xml","UTF-8",
                          XML_PARSE_NONET|XML_PARSE_NOERROR|XML_PARSE_NOWARNING);
    if (!db->doc || db->doc->intSubset || db->doc->extSubset) fail("invalid KDBX XML");
    xmlNode *top=xmlDocGetRootElement(db->doc);
    db->meta=child(top,"Meta");
    db->root=child(top,"Root");
    db->group=child(db->root,"Group");
    if (!is(top,"KeePassFile") || !db->meta || !db->group) fail("missing KeePass XML structure");
}

enum { TITLE, USER, PASSWORD, URL, OTP, NOTES, COUNT };
static const char *names[COUNT]={"Title","UserName","Password","URL","otp","Notes"};
static const char *labels[COUNT]={"Title","Username","Password","URL","OTP","Notes"};
typedef struct { char *v[COUNT]; } Fields;

static xmlNode *string_node(xmlNode *entry, const char *name)
{
    xmlNode *found=NULL;
    for (xmlNode *n=entry->children;n;n=n->next) if (is(n,"String")) {
        char *key=content(child(n,"Key"));
        if (!strcmp(key,name)) {
            if (found) fail("duplicate entry field %s",name);
            found=n;
        }
        free(key);
    }
    return found;
}

/* Also cover legacy unprotected strings and snapshots on the next save. */
void protect_secrets(xmlNode *root)
{
    for (xmlNode *n=root;n;n=n->next) {
        if (n->type!=XML_ELEMENT_NODE) continue;
        if (is(n,"String") && is(n->parent,"Entry")) {
            char *key=content(child(n,"Key"));
            if (!strcmp(key,"Password") || !strcmp(key,"otp") || !strcmp(key,"TOTP")) {
                xmlNode *value=child(n,"Value");
                if (!value || xmlChildElementCount(value) ||
                    !xmlSetProp(value,BAD_CAST "Protected",BAD_CAST "True"))
                    fail("cannot protect malformed entry field");
            }
            free(key);
        }
        protect_secrets(n->children);
    }
}

static xmlNode *lookup(xmlNode *entry, int i)
{
    xmlNode *n=string_node(entry,names[i]);
    if (i==OTP) {
        xmlNode *old=string_node(entry,"TOTP");
        if (n && old) fail("entry has both otp and TOTP, resolve in KeePassXC first");
        if (!n) n=old;
    }
    return n;
}

static char *read_field(xmlNode *entry, int i)
{
    return content(child(lookup(entry,i),"Value"));
}

static char *identifier(const char *title, const char *user)
{
    if (strpbrk(title,"\r\n") || strpbrk(user,"\r\n"))
        fail("multiline entry identifiers are unsupported");
    return format("%s%s%s",title,*user?"/":"",user);
}

/* Slash separates components. Escape literal delimiters and line breaks so
 * an imported group's name can round-trip through the group picker. */
static char *group_name(xmlNode *group)
{
    char *name=content(child(group,"Name"));
    if (!*name) { free(name); return format("%%00"); }
    char *escaped=alloc(strlen(name)*3+1), *p=escaped;
    for (const unsigned char *s=(Byte *)name;*s;s++) {
        if (*s=='/' || *s=='%' || *s<32) p+=sprintf(p,"%%%02X",*s);
        else *p++=(char)*s;
    }
    free(name);
    return escaped;
}

static char *group_path(xmlNode *group)
{
    char *name=group_name(group);
    if (!is(group->parent,"Group")) return name;
    char *base=group_path(group->parent);
    char *path=format("%s/%s",base,name);
    free(name); free(base);
    return path;
}

static xmlNode *subgroup(xmlNode *parent,const char *name,const char *trash)
{
    xmlNode *result=NULL;
    for (xmlNode *g=parent->children;g;g=g->next) if (is(g,"Group")) {
        char *candidate=group_name(g);
        bool match=!strcmp(candidate,name);
        free(candidate);
        if (!match) continue;
        if (result) fail("ambiguous group path, resolve in KeePassXC");
        char *uuid=content(child(g,"UUID"));
        if (*trash && !strcmp(uuid,trash)) fail("cannot use the recycle bin");
        free(uuid);
        result=g;
    }
    return result;
}

static char *new_name(const char *name)
{
    if (!*name || !strcmp(name,".") || !strcmp(name,"..") || strchr(name,'/') ||
        strstr(name,"%00")) fail("invalid group name");
    for (const char *p=name;*p;p++) if (*p=='%') {
        if (strncmp(p,"%25",3) && strncmp(p,"%2F",3))
            fail("use %%25 for percent and %%2F for slash");
        p+=2;
    }
    char *raw=xmlURIUnescapeString(name,0,NULL);
    if (!raw || !raw[strspn(raw," \t")]) fail("empty group name");
    char *out=format("%s",raw);
    xmlFree(raw);
    return out;
}

static xmlNode *resolve_group(Database *db,const char *path,bool create)
{
    char *copy=format("%s",path), *rest=copy, *part;
    char *root=group_name(db->group), *trash=content(child(db->meta,"RecycleBinUUID"));
    xmlNode *group=db->group;
    unsigned depth=0;
    while ((part=strsep(&rest,"/"))) {
        if (part==copy && !strcmp(part,root)) continue;
        if (!*part) fail("empty group path component");
        xmlNode *next=subgroup(group,part,trash);
        depth++;
        if (!next) {
            if (!create) fail("group missing, reload and try again");
            if (depth>64) fail("group nesting too deep");
            char *name=new_name(part);
            next=object(group,name);
            free(name);
        }
        group=next;
    }
    free(trash); free(root); free(copy);
    return group;
}

typedef struct {
    const char *target, *trash;
    xmlNode *match, *skip;
    bool menu;
} Search;

static void menu_row(xmlNode *entry,const char *id,const char *user);

static void visit(xmlNode *group, Search *s)
{
    if (!s->target && !s->menu) {
        char *path=group_path(group);
        printf("G%s\n",path);
        free(path);
    }
    for (xmlNode *n=group->children;n;n=n->next) {
        if (!is(n,"Entry") || n==s->skip) continue;
        char *t=read_field(n,TITLE), *u=read_field(n,USER), *id=identifier(t,u);
        if (s->menu) menu_row(n,id,u);
        else if (!s->target) printf("E%s\n",id);
        else if (!strcmp(s->target,id)) {
            if (s->match) fail("ambiguous entry, resolve duplicate names in KeePassXC");
            s->match=n;
        }
        free(t); free(u); free(id);
    }
    for (xmlNode *n=group->children;n;n=n->next) if (is(n,"Group")) {
        char *uuid=content(child(n,"UUID"));
        if (!*s->trash || strcmp(uuid,s->trash)) visit(n,s);
        free(uuid);
    }
}

static xmlNode *find(Database *db, const char *id, xmlNode *skip, bool menu)
{
    char *trash=content(child(db->meta,"RecycleBinUUID"));
    Search s={id,trash,NULL,skip,menu};
    visit(db->group,&s);
    free(trash);
    return s.match;
}

/* Accept simple seeds and the otpauth URIs produced by KeePassXC. */
static char *parse_seed(const char *otp_value, bool for_code, const char **error)
{
    if (strncasecmp(otp_value,"otpauth://",10)) {
        if (strstr(otp_value,"://")) { *error="unsupported OTP URI"; return NULL; }
        return format("%s",otp_value);
    }
    if (strncasecmp(otp_value,"otpauth://totp/",15)) { *error="only TOTP is supported"; return NULL; }
    const char *q=strchr(otp_value,'?');
    if (!q) { *error="invalid OTP URI"; return NULL; }
    char *copy=format("%s",q+1), *rest=copy, *item, *secret=NULL;
    char *fragment=strchr(copy,'#');
    if (fragment) *fragment=0;
    while ((item=strsep(&rest,"&"))) {
        char *val=strchr(item,'=');
        if (!val) continue;
        *val++=0;
        if (!strcasecmp(item,"secret")) {
            if (secret || strcasestr(val,"%00")) { *error="invalid OTP URI secret"; break; }
            char *raw=xmlURIUnescapeString(val,0,NULL);
            if (!raw) { *error="invalid OTP URI"; break; }
            secret=format("%s",raw);
            explicit_bzero(raw,strlen(raw)); xmlFree(raw);
        }
        if (for_code && ((!strcasecmp(item,"algorithm") && strcasecmp(val,"SHA1")) ||
                         (!strcasecmp(item,"digits") && strcmp(val,"6")) ||
                         (!strcasecmp(item,"period") && strcmp(val,"30")))) {
            *error="OTP helper supports SHA1, 6 digits and a 30-second period only";
            break;
        }
    }
    explicit_bzero(copy,strlen(q+1)); free(copy);
    if (!*error && (!secret || !*secret)) *error="missing OTP secret in URI";
    if (*error) { wipe_text(secret); return NULL; }
    return secret;
}

static char *seed(const char *value,bool for_code)
{
    const char *error=NULL;
    char *raw=parse_seed(value,for_code,&error);
    if (error) fail("%s",error);
    return raw;
}

/* Match the otp command's precedence for imported entries. */
static char *otp_value(xmlNode *entry)
{
    char *value=content(child(string_node(entry,"TOTP"),"Value"));
    if (*value) return value;
    wipe_text(value);
    return content(child(string_node(entry,"otp"),"Value"));
}

/* Inspect XML text in place. The launcher needs no password or notes data. */
static bool populated(xmlNode *entry,int field)
{
    xmlNode *v=child(string_node(entry,names[field]),"Value");
    for (xmlNode *p=v?v->children:NULL;p;p=p->next) {
        if (p->type!=XML_TEXT_NODE && p->type!=XML_CDATA_SECTION_NODE) continue;
        const char *s=(const char *)p->content;
        if (s && *s && (field==PASSWORD || s[strspn(s," \t\r\n")])) return true;
    }
    return false;
}

/* UUIDs stay inside pass. Only the label goes to dmenu or rofi. */
static char *entry_uuid(xmlNode *entry)
{
    char *uuid=content(child(entry,"UUID"));
    if (strlen(uuid)!=UUID_SIZE-1 || strcmp(uuid+22,"==") ||
        strspn(uuid,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")!=22)
        *uuid=0; /* Still selectable, but cannot be remembered. */
    return uuid;
}

static void menu_row(xmlNode *entry,const char *id,const char *user)
{
    char *value=otp_value(entry);
    const char *error=NULL;
    char *raw=*value?parse_seed(value,true,&error):NULL;
    bool code=raw && raw[strspn(raw," \t\r\n")];
    wipe_text(raw); wipe_text(value);
    char *uuid=entry_uuid(entry);
    printf("%s\t%s\t%s%s%s%s%s\n",id,uuid,
           populated(entry,PASSWORD)?"p":"",
           user[strspn(user," \t\r\n")]?"u":"",
           code?"o":"",populated(entry,URL)?"l":"",
           populated(entry,NOTES)?"n":"");
    free(uuid);
}

/* Encode UTF-8 bytes, leaving only RFC 3986 unreserved bytes literal.
 * The colon between the two encoded label components is intentional. */
static char *component(const char *value)
{
    static const char hex[]="0123456789ABCDEF";
    size_t n=strlen(value);
    if (n>INPUT_LIMIT) fail("OTP component too large");
    char *out=alloc(3*n+1), *w=out;
    for (const Byte *p=(const Byte *)value;*p;p++) {
        Byte c=*p;
        if ((c>='A' && c<='Z') || (c>='a' && c<='z') ||
            (c>='0' && c<='9') || strchr("-._~",c)) *w++=c;
        else {
            *w++='%'; *w++=hex[c>>4]; *w++=hex[c&15];
        }
    }
    return out;
}

static char *otp_uri(const char *title, const char *user, const char *secret)
{
    if (!*secret) return alloc(1);
    if (strstr(secret,"://")) fail("expected only an OTP secret, not a URI");
    char *issuer=component(title), *account=component(user), *key=component(secret);
    char *uri=format("otpauth://totp/%s%s%s?secret=%s&period=30&digits=6&issuer=%s",
                     issuer,*account?":":"",account,key,issuer);
    wipe_text(issuer); wipe_text(account); wipe_text(key);
    return uri;
}

/* Expand raw seeds and the exact placeholder used by the older writer.
 * Never reconstruct imported URIs that may carry provider-specific options. */
static char *display_otp(const Fields *f)
{
    const char *s=f->v[OTP];
    const char prefix[]="otpauth://totp/pass?secret=";
    if (!strncasecmp(s,prefix,sizeof prefix-1) && !strpbrk(s+sizeof prefix-1,"&#")) {
        char *raw=seed(s,false);
        char *uri=otp_uri(f->v[TITLE],f->v[USER],raw);
        wipe_text(raw);
        return uri;
    }
    if (!strncasecmp(s,"otpauth://",10)) return format("%s",s);
    return otp_uri(f->v[TITLE],f->v[USER],s);
}

static void save_otp(xmlNode *entry, const char *title, const char *user, const char *value)
{
    xmlNode *n=lookup(entry,OTP);
    if (!*value && !n) return;
    if (!n) n=add(entry,"String",NULL);
    set(n,"Key","otp");
    if (!strncasecmp(value,"otpauth://",10)) {
        char *raw=seed(value,false);
        wipe_text(raw);
        set(n,"Value",value);
    } else {
        char *uri=otp_uri(title,user,value);
        set(n,"Value",uri);
        wipe_text(uri);
    }
}

static void modified(xmlNode *entry)
{
    xmlNode *times=child(entry,"Times");
    if (!times) times=add(entry,"Times",NULL);
    stamp(times,"LastModificationTime");
}

static void relocate(Database *db,xmlNode *node,xmlNode *dest)
{
    xmlNode *from=node->parent;
    if (from==dest) return;
    if (db->version>=0x40001) {
        char *uuid=content(child(from,"UUID"));
        if (!*uuid) fail("source group has no UUID");
        set(node,"PreviousParentGroup",uuid);
        free(uuid);
    }
    xmlUnlinkNode(node);
    if (!xmlAddChild(dest,node)) fail("cannot move node");
    xmlNode *times=child(node,"Times");
    if (!times) times=add(node,"Times",NULL);
    stamp(times,"LocationChanged");
}

static bool remove_object(Database *db,xmlNode *object)
{
    char *uuid=content(child(object,"UUID"));
    if (!*uuid) fail("missing object UUID");
    xmlNode *deleted=child(db->root,"DeletedObjects");
    if (!deleted) deleted=add(db->root,"DeletedObjects",NULL);
    xmlNode *item=add(deleted,"DeletedObject",NULL);
    add(item,"UUID",uuid); stamp(item,"DeletionTime"); free(uuid);
    xmlUnlinkNode(object); xmlFreeNode(object);
    return true;
}

static bool references(Database *db,const char *key,const char *uuid)
{
    char *value=content(child(db->meta,key));
    bool matches=*value && !strcmp(value,uuid);
    free(value);
    return matches;
}

typedef struct { unsigned entries, groups; } Contents;

/* Count only live children. History records belong to their entry. */
static bool inspect_group(Database *db,xmlNode *group,Contents *count)
{
    char *id=content(child(group,"UUID"));
    bool allowed=*id && !references(db,"EntryTemplatesGroup",id) && !references(db,"RecycleBinUUID",id);
    free(id);
    if (!allowed) return false;
    for (xmlNode *n=group->children;n;n=n->next) {
        if (is(n,"Entry")) count->entries++;
        if (is(n,"Group")) {
            count->groups++;
            if (!inspect_group(db,n,count)) return false;
        }
    }
    return true;
}

/* Record a DeletedObject for every removed UUID so a sync can see each
 * deletion. Preserve references to surviving groups in the vault metadata. */
static void delete_tree(Database *db,xmlNode *group,const char *parent_id)
{
    for (xmlNode *n=group->children,*next;n;n=next) {
        next=n->next;
        if (is(n,"Group")) delete_tree(db,n,parent_id);
        else if (is(n,"Entry")) remove_object(db,n);
    }
    char *id=content(child(group,"UUID"));
    const char *keys[]={"LastSelectedGroup","LastTopVisibleGroup"};
    for (int i=0;i<2;i++)
        if (references(db,keys[i],id)) set(db->meta,keys[i],parent_id);
    free(id);
    remove_object(db,group);
}

static bool remove_group(Database *db,xmlNode *src,Task *task)
{
    bool cleanup=task->cmd==MOVE_ENTRY;
    if (cleanup) {
        if (src==db->group) return false;
        for (xmlNode *n=src->children;n;n=n->next)
            if (is(n,"Entry") || is(n,"Group")) return false;
    }
    if (src==db->group) fail("the top-level group cannot be deleted");
    Contents count={0};
    if (!inspect_group(db,src,&count)) {
        if (cleanup) return false;
        fail("cannot delete a tree containing a reserved group or one without a UUID");
    }
    char *path=group_path(src);
    char *summary=cleanup?format("%s is now empty.",path):
        format("Permanently delete %u entr%s and %u subgroup%s along with this group?\n%s\nThis cannot be undone.",
               count.entries,count.entries==1?"y":"ies",count.groups,count.groups==1?"":"s",path);
    free(path);
    size_t len=strlen(summary);
    char answer=0;
    if (len>=DIALOG_CAP || write(task->dialog,summary,len)!=(ssize_t)len ||
        read(task->dialog,&answer,1)!=1 || (answer!='Y' && answer!='N'))
        fail("group confirmation interrupted");
    free(summary);
    if (answer=='N') return false;
    xmlNode *parent=src->parent;
    char *parent_id=content(child(parent,"UUID"));
    if (!*parent_id) fail("missing parent group UUID");
    delete_tree(db,src,parent_id);
    free(parent_id);
    modified(parent);
    return true;
}

static bool update_group(Database *db,Task *task)
{
    xmlNode *src=resolve_group(db,task->source,false);
    if (task->cmd==DELETE_GROUP) return remove_group(db,src,task);
    if (task->cmd==RENAME_GROUP) {
        char *name=new_name(task->destination);
        if (src!=db->group && subgroup(src->parent,task->destination,""))
            fail("a group with that name already exists");
        set(src,"Name",name);
        free(name);
        modified(src);
        return true;
    }
    xmlNode *dest=resolve_group(db,task->destination,true);
    if (src==dest) fail("choose a different destination");
    unsigned moved=0;
    for (xmlNode *node=src->children,*next;node;node=next) {
        next=node->next;
        if (!is(node,"Entry")) continue;
        relocate(db,node,dest);
        moved++;
    }
    if (!moved) fail("no direct entries to move");
    modified(src); modified(dest);
    return true;
}

static bool edit_otp(xmlNode *entry)
{
    char *title=read_field(entry,TITLE), *user=read_field(entry,USER);
    char *secret=prompt("OTP secret only (leave blank to keep current value)");
    bool change=*secret!=0;
    if (change) {
        if (strstr(secret,"://")) fail("paste only the OTP secret here");
        save_otp(entry,title,user,secret);
        modified(entry);
    }
    wipe_text(secret); free(title); free(user);
    return change;
}

static void store_entry(Database *db, xmlNode *entry, Fields *f, const char *destination)
{
    if (!*f->v[TITLE] || !*f->v[PASSWORD]) fail("title and password are required");
    char *id=identifier(f->v[TITLE],f->v[USER]);
    if (find(db,id,entry,false)) fail("entry already exists or has a conflicting identifier");
    free(id);
    if (!entry) entry=object(resolve_group(db,destination,true),NULL);
    for (int i=0;i<COUNT;i++) {
        if (i==OTP) {
            save_otp(entry,f->v[TITLE],f->v[USER],f->v[OTP]);
            continue;
        }
        xmlNode *n=lookup(entry,i);
        if (!n) n=add(entry,"String",NULL);
        set(n,"Key",names[i]);
        set(n,"Value",f->v[i]);
    }
    modified(entry);
}

static Fields new_fields(Task *t)
{
    Fields f={.v={[TITLE]=t->title,[USER]=t->username,[URL]=t->url,[NOTES]=t->notes}};
    f.v[PASSWORD]=prompt("Password (leave blank to generate)");
    if (!*f.v[PASSWORD]) {
        wipe_text(f.v[PASSWORD]);
        Generation gen;
        if (write(t->dialog,"G",1)!=1 || read(t->dialog,&gen,sizeof gen)!=sizeof gen)
            fail("Add cancelled.");
        f.v[PASSWORD]=generate(gen);
    }
    close(t->dialog);
    f.v[OTP]=prompt("OTP secret or otpauth URI (optional)");
    return f;
}

static char *editor_value(char **rest, const char *label)
{
    char *row=strsep(rest,"\n");
    size_t len=strlen(label);
    if (!row || strncmp(row,label,len) || row[len]!=':')
        fail("keep field labels and order, expected %s",label);
    char *value=row+len+1;
    return *value==' '?value+1:value;
}

static Fields edit_fields(Fields f)
{
    for (int i=0;i<NOTES;i++) if (strchr(f.v[i],'\n'))
        fail("multiline fields other than Notes cannot be edited");
    char *shown=display_otp(&f);
    char *text=format("Title: %s\nUsername: %s\nPassword: %s\nURL: %s\n"
                      "OTP: %s\nNotes:\n%s\n",
                      f.v[TITLE],f.v[USER],f.v[PASSWORD],f.v[URL],shown,f.v[NOTES]);
    char *edited=edit_text(text), *rest=edited;
    wipe_text(text);
    size_t bytes=strlen(edited);
    Fields result={0};
    for (int i=0;i<NOTES;i++)
        result.v[i]=format("%s",editor_value(&rest,labels[i]));
    if (*shown && !strcmp(shown,result.v[OTP]) &&
        (strcmp(f.v[TITLE],result.v[TITLE]) || strcmp(f.v[USER],result.v[USER]))) {
        /* Follow a rename only when the original URI matches our template. */
        char *raw=seed(shown,false);
        char *original=otp_uri(f.v[TITLE],f.v[USER],raw);
        if (!strcmp(original,shown)) {
            wipe_text(result.v[OTP]);
            result.v[OTP]=otp_uri(result.v[TITLE],result.v[USER],raw);
        }
        wipe_text(raw); wipe_text(original);
    }
    if (*editor_value(&rest,labels[NOTES])) fail("put notes on lines below Notes:");
    char *notes=rest?rest:"";
    size_t len=strlen(notes);
    if (len && notes[len-1]=='\n') notes[len-1]=0;
    result.v[NOTES]=format("%s",notes);
    for (int i=0;i<COUNT;i++) wipe_text(f.v[i]);
    wipe_text(shown);
    explicit_bzero(edited,bytes); free(edited);
    return result;
}

bool entries(Database *db,Task *task)
{
    Command cmd=task->cmd;
    if (cmd==RENAME_GROUP || cmd==MOVE_GROUP || cmd==DELETE_GROUP) return update_group(db,task);
    xmlNode *entry=NULL;
    if (cmd!=ADD) {
        entry=find(db,task->id,NULL,cmd==MENU_LIST);
        if (!task->id) return false; /* Only the entry list was requested. */
        if (!entry) fail("entry not found");
        if (task->uuid && *task->uuid) {
            char *uuid=entry_uuid(entry);
            if (strcmp(uuid,task->uuid)) fail("entry changed, reopen the menu");
            free(uuid);
        }
    }
    if (cmd==DELETE_ENTRY) return remove_object(db,entry);
    if (cmd==EDIT_OTP) return edit_otp(entry);
    if (cmd==MOVE_ENTRY) {
        xmlNode *src=entry->parent, *dest=resolve_group(db,task->destination,true);
        if (src==dest) fail("choose a different destination");
        relocate(db,entry,dest);
        modified(src); modified(dest);
        remove_group(db,src,task);
        return true;
    }
    /* Zero denotes Title, which is never a clipboard or QR action. */
    static const int fields[NCOMMANDS]={
        [COPY_USER]=USER, [COPY_PASSWORD]=PASSWORD, [COPY_URL]=URL, [COPY_NOTES]=NOTES,
        [COPY_SEED]=OTP, [OTP_CODE]=OTP, [QR]=PASSWORD
    };
    if (cmd<NCOMMANDS && fields[cmd]) {
        int i=fields[cmd];
        char *value=cmd==OTP_CODE?otp_value(entry):read_field(entry,i);
        if (i==OTP) {
            char *raw=seed(value,cmd==OTP_CODE);
            if (cmd==OTP_CODE) otp(raw); else clipboard(raw);
            wipe_text(raw);
        } else if (cmd==QR) qr(value);
        else clipboard(value);
        wipe_text(value);
        return false;
    }
    Fields f={0};
    if (cmd==ADD) f=new_fields(task);
    else for (int i=0;i<COUNT;i++) f.v[i]=read_field(entry,i);
    if (cmd==EDIT) f=edit_fields(f);
    if (cmd==ADD || cmd==EDIT) {
        store_entry(db,entry,&f,task->destination);
    } else {
        char *path=group_path(entry->parent);
        printf("Group: %s\n",path);
        free(path);
        for (int i=0;i<COUNT;i++) printf("%s: %s\n",labels[i],f.v[i]);
    }
    for (int i=0;i<COUNT;i++) wipe_text(f.v[i]);
    return cmd==ADD || cmd==EDIT;
}
