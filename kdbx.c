/* KDBX 4.0/4.1 framing. See https://keepass.info/help/kb/kdbx.html */
#include "pass.h"
#include <fcntl.h>
#include <sched.h>
#include <endian.h>
#include <sys/file.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <nettle/salsa20.h>
#include <zlib.h>
#ifdef USE_LIBARGON2
#include <argon2.h>
#else
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/thread.h>
#endif

static const Byte magic[]={3,0xd9,0xa2,0x9a,0x67,0xfb,0x4b,0xb5};
static const Byte cipher_id[2][16]={
    {0x31,0xc1,0xf2,0xe6,0xbf,0x71,0x43,0x50, 0xbe,0x58,0x05,0x21,0x6a,0xfc,0x5a,0xff},
    {0xd6,0x03,0x8a,0x2b,0x8b,0x6f,0x4c,0xb5, 0xa5,0x24,0x33,0x9a,0x31,0xdb,0xb5,0x9a}
};
static const Byte kdf_id[4][16]={
    [ARGON_D]={0xef,0x63,0x6d,0xdf,0x8c,0x29,0x44,0x4b, 0x91,0xf7,0xa9,0xa4,0x03,0xe3,0x0a,0x0c},
    [ARGON_ID]={0x9e,0x29,0x8b,0x19,0x56,0xdb,0x47,0x73, 0xb2,0x3d,0xfc,0x3e,0xc6,0xf0,0xa1,0xe6},
    [AES_KDF]={0xc9,0xd9,0xf3,0x9a,0x62,0x8a,0x44,0x60, 0xbf,0x74,0x0d,0x08,0xc1,0x8a,0x4f,0xea}
};

typedef struct { Byte enc[32], auth[64]; } Keys;
static Span take(Span *s, size_t n)
{
    if (n>s->n) fail("truncated KDBX data");
    Span v={s->p,n};
    s->p+=n; s->n-=n;
    return v;
}
static Byte byte(Span *s) { return *take(s,1).p; }
static uint32_t u32(Span *s)
{
    uint32_t v;
    memcpy(&v,take(s,4).p,4);
    return le32toh(v);
}
static uint32_t value32(Span s)
{
    if (s.n!=4) fail("bad KDBX integer");
    return u32(&s);
}
static uint64_t value64(Span s)
{
    uint64_t v;
    if (s.n!=8) fail("bad KDBX integer");
    memcpy(&v,s.p,8);
    return le64toh(v);
}
static Span field(Span *s) { uint32_t n=u32(s); return take(s,n); }
static void put32(Buf *b, uint32_t n) { n=htole32(n); append(b,&n,4); }
static void record(Buf *b, Byte id, const void *p, size_t n)
{
    append(b,&id,1); put32(b,n); append(b,p,n);
}
static void rec32(Buf *b, Byte id, uint32_t n)
{
    n=htole32(n); record(b,id,&n,4);
}

static unsigned processors(void)
{
    cpu_set_t set;
    if (!sched_getaffinity(0,sizeof set,&set) && CPU_COUNT(&set)>0) return CPU_COUNT(&set);
    long n=sysconf(_SC_NPROCESSORS_ONLN);
    return n>0?(unsigned)n:1;
}

void set_kdf(Database *db, Kdf overrides)
{
    Kdf *k=&db->kdf;
    if (!k->type || (overrides.type && overrides.type!=k->type)) {
        unsigned cores=processors();
        *k=(Kdf){overrides.type?overrides.type:ARGON_D,65536,cores<4?cores:4,0x13,10};
    }
    if (overrides.iterations) k->iterations=overrides.iterations;
    if (overrides.memory) k->memory=overrides.memory;
    if (overrides.lanes) k->lanes=overrides.lanes;
    const char *error=kdf_error(k);
    if (error) fail("%s",error);
}

const char *kdf_error(const Kdf *k)
{
    if (!k->iterations) return "invalid KDF iteration count";
    if (k->type==AES_KDF) {
        if (k->memory || k->lanes) return "choose an Argon2 KDF for memory and parallelism";
        if (k->iterations>1000000000ULL) return "AES-KDF exceeds supported cost";
    } else {
        if (k->version!=0x13 && k->version!=0x10) return "unsupported Argon2 version";
        if (!k->lanes || k->lanes>256 || k->memory<8*k->lanes ||
            k->memory>1048576 || k->iterations>10000 ||
            k->iterations*k->memory>16777216)
            return "unsupported Argon2 cost (need >=8 KiB/lane, <=1 GiB, <=256 lanes, "
                 "<=10000 iterations and <=16 GiB total memory passes)";
    }
    return NULL;
}

static Span parse_kdf(Database *db, Span s)
{
    if (byte(&s)!=0 || byte(&s)!=1) fail("unsupported KDF dictionary version");
    Kdf k={0};
    Span salt={0};
    const char *names[]={"$UUID","S","R","I","M","P","V"};
    const Byte types[]={0x42,0x42,5,5,5,4,4};
    unsigned seen=0;
    for (;;) {
        Byte type=byte(&s);
        if (!type) break;
        Span name=field(&s), v=field(&s);
        int i=0;
        while (i<7 && (name.n!=strlen(names[i]) || memcmp(name.p,names[i],name.n))) i++;
        if (i==7 || type!=types[i] || (seen&(1u<<i)))
            fail("unsupported or duplicate KDF parameter");
        seen|=1u<<i;
        switch (i) {
        case 0:
            for (int a=ARGON_D;a<=AES_KDF;a++)
                if (v.n==16 && !memcmp(v.p,kdf_id[a],16)) k.type=a;
            if (!k.type) fail("unsupported KDF plugin");
            break;
        case 1: salt=v; break;
        case 2: case 3: k.iterations=value64(v); break;
        case 4:
            if (value64(v)%1024 || value64(v)>1073741824ULL)
                fail("unsupported Argon2 memory size");
            k.memory=value64(v)/1024; break;
        case 5: k.lanes=value32(v); break;
        case 6: k.version=value32(v); break;
        }
    }
    if (s.n || seen!=(k.type==AES_KDF?7u:123u) ||
        (k.type==AES_KDF?salt.n!=32:(salt.n<8 || salt.n>1024)))
        fail("invalid KDF dictionary");
    db->kdf=k;
    set_kdf(db,(Kdf){0});
    return salt;
}

static void param(Buf *b, Byte type, const char *name, const void *v, size_t n)
{
    record(b,type,name,strlen(name));
    put32(b,n); append(b,v,n);
}
static void kdf_header(Buf *b, Kdf k, Byte salt[32])
{
    Buf dict={0};
    append(&dict,"\0\1",2);
    param(&dict,0x42,"$UUID",kdf_id[k.type],16);
    param(&dict,0x42,"S",salt,32);
    uint64_t iterations=htole64(k.iterations), mem=htole64((uint64_t)k.memory*1024);
    uint32_t lanes=htole32(k.lanes), version=htole32(k.version);
    param(&dict,5,k.type==AES_KDF?"R":"I",&iterations,8);
    if (k.type!=AES_KDF) {
        param(&dict,5,"M",&mem,8);
        param(&dict,4,"P",&lanes,4);
        param(&dict,4,"V",&version,4);
    }
    append(&dict,"",1);
    record(b,11,dict.p,dict.n);
    release(&dict);
}

static void transform(Kdf k, Span salt, Byte *key, Byte *out)
{
    if (k.type==AES_KDF) {
        Byte tmp[32]; int n;
        memcpy(tmp,key,32);
        EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
        if (!ctx || !EVP_EncryptInit_ex(ctx,EVP_aes_256_ecb(),NULL,salt.p,NULL) ||
            !EVP_CIPHER_CTX_set_padding(ctx,0)) fail("AES-KDF initialization failed");
        for (uint64_t i=0;i<k.iterations;i++)
            if (!EVP_EncryptUpdate(ctx,tmp,&n,tmp,32) || n!=32) fail("AES-KDF failed");
        EVP_CIPHER_CTX_free(ctx);
        if (!SHA256(tmp,32,out)) fail("SHA256 failed");
        explicit_bzero(tmp,32);
        return;
    }
#ifdef USE_LIBARGON2
    if (argon2_hash(k.iterations,k.memory,k.lanes,key,32,salt.p,salt.n,out,32,NULL,0,
                    k.type==ARGON_D?Argon2_d:Argon2_id,k.version)!=ARGON2_OK)
        fail("Argon2 failed");
#else
    uint32_t iterations=k.iterations, threads=processors();
    if (threads>k.lanes) threads=k.lanes;
    if (threads>4) threads=4;
    if (threads>1 && !OSSL_set_max_threads(NULL,threads)) threads=1;
    OSSL_PARAM params[]={
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD,key,32),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT,salt.p,salt.n),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ITER,&iterations),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST,&k.memory),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_LANES,&k.lanes),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_THREADS,&threads),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_VERSION,&k.version),
        OSSL_PARAM_END
    };
    EVP_KDF *impl=EVP_KDF_fetch(NULL,k.type==ARGON_D?"ARGON2D":"ARGON2ID",NULL);
    EVP_KDF_CTX *ctx=impl?EVP_KDF_CTX_new(impl):NULL;
    if (!ctx || EVP_KDF_derive(ctx,out,32,params)!=1) fail("OpenSSL Argon2 failed");
    EVP_KDF_CTX_free(ctx); EVP_KDF_free(impl);
    OSSL_set_max_threads(NULL,0);
#endif
}

/* A cached transform is usable only for the identical validated header.
 * The header MAC and every payload MAC are still checked on every open.
 * A save always generates fresh salts and computes a fresh transform. */
static void derive(Keys *keys, Kdf k, Span salt, Byte *seed, Session *session,
                   const Byte header[32], bool writing)
{
    Byte material[65];
    memcpy(material,seed,32);
    Derived *d=&session->derived;
    if (writing || CRYPTO_memcmp(header,d->header,32)!=0) {
        transform(k,salt,session->composite,d->transformed);
        memcpy(d->header,header,32);
    }
    memcpy(material+32,d->transformed,32);
    material[64]=1;
    if (!SHA256(material,64,keys->enc) || !SHA512(material,65,keys->auth))
        fail("key derivation failed");
    explicit_bzero(material,sizeof material);
}

/* The header uses index -1, without the block-size prefix. */
static void mac(Keys *keys, uint64_t i, Span data, Byte out[32])
{
    Byte input[72], secret[64];
    uint64_t index=htole64(i);
    memcpy(input,&index,8);
    memcpy(input+8,keys->auth,64);
    if (!SHA512(input,72,secret)) fail("block key failed");
    Buf b={0};
    if (i!=UINT64_MAX) {
        append(&b,&index,8); put32(&b,data.n); append(&b,data.p,data.n);
        data=(Span){b.p,b.n};
    }
    if (!HMAC(EVP_sha256(),secret,64,data.p,data.n,out,NULL)) fail("HMAC failed");
    explicit_bzero(secret,sizeof secret); explicit_bzero(input,sizeof input);
    release(&b);
}

static Buf crypt_body(bool encrypt, bool chacha, Keys *keys, Byte *nonce, Buf in)
{
    Byte iv[16]={0};
    memcpy(iv+(chacha?4:0),nonce,chacha?12:16);
    const EVP_CIPHER *type=chacha?EVP_chacha20():EVP_aes_256_cbc();
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    Buf out={.cap=in.n+EVP_MAX_BLOCK_LENGTH+1};
    out.p=alloc(out.cap);
    int n,end;
    if (!ctx || !EVP_CipherInit_ex(ctx,type,NULL,keys->enc,iv,encrypt) ||
        !EVP_CipherUpdate(ctx,out.p,&n,in.p,in.n) ||
        !EVP_CipherFinal_ex(ctx,out.p+n,&end)) fail("payload cipher or padding error");
    out.n=n+end;
    EVP_CIPHER_CTX_free(ctx);
    release(&in);
    return out;
}

static Buf gzip_data(Buf in, bool encode)
{
    z_stream z={.next_in=in.p,.avail_in=in.n};
    int status=encode?deflateInit2(&z,6,Z_DEFLATED,31,8,Z_DEFAULT_STRATEGY):inflateInit2(&z,31);
    if (status!=Z_OK) fail("gzip initialization failed");
    Buf out={0};
    Byte tmp[32768];
    do {
        z.next_out=tmp; z.avail_out=sizeof tmp;
        status=encode?deflate(&z,Z_FINISH):inflate(&z,Z_NO_FLUSH);
        if (status!=Z_OK && status!=Z_STREAM_END) fail("gzip stream error");
        append(&out,tmp,sizeof tmp-z.avail_out);
    } while (status!=Z_STREAM_END);
    if (z.avail_in) fail("unexpected trailing gzip data");
    if (encode) deflateEnd(&z); else inflateEnd(&z);
    release(&in);
    explicit_bzero(tmp,sizeof tmp);
    return out;
}

typedef struct {
    EVP_CIPHER_CTX *cha;
    struct salsa20_ctx salsa;
    Byte block[64];
    size_t left;
} Stream;

static void stream_init(Stream *s, unsigned type, Span key)
{
    Byte hash[64], iv[16]={0};
    if (type==3) {
        if (!SHA512(key.p,key.n,hash)) fail("inner key hash failed");
        memcpy(iv+4,hash+32,12);
        s->cha=EVP_CIPHER_CTX_new();
        if (!s->cha || !EVP_EncryptInit_ex(s->cha,EVP_chacha20(),NULL,hash,iv))
            fail("cannot initialize inner ChaCha20");
    } else if (type==2) {
        if (!SHA256(key.p,key.n,hash)) fail("inner key hash failed");
        salsa20_256_set_key(&s->salsa,hash);
        salsa20_set_nonce(&s->salsa,(const Byte *)"\xe8\x30\x09\x4b\x97\x20\x5d\x2a");
    } else fail("unsupported KDBX inner stream %u",type);
    explicit_bzero(hash,sizeof hash);
}

static void stream_xor(Stream *s, Byte *p, size_t n)
{
    if (s->cha) {
        int count;
        if (n && (!EVP_EncryptUpdate(s->cha,p,&count,p,n) || (size_t)count!=n))
            fail("inner stream failed");
    } else {
        for (size_t i=0;i<n;i++) {
            if (!s->left) {
                static const Byte zeros[64]={0};
                salsa20_crypt(&s->salsa,64,s->block,zeros);
                s->left=64;
            }
            p[i]^=s->block[64-s->left--];
        }
    }
}

static size_t decode(Byte *p)
{
    size_t n=0;
    for (size_t i=0;p[i];i++) if (!strchr(" \r\n\t",p[i])) p[n++]=p[i];
    p[n]=0;
    if (!n) return 0;
    if (n%4) fail("invalid protected field encoding");
    int pad=(p[n-1]=='=')+(p[n-2]=='=');
    if (memchr(p,'=',n-pad)) fail("invalid protected field padding");
    int len=EVP_DecodeBlock(p,p,n);
    if (len<pad) fail("invalid protected field encoding");
    return len-pad;
}

/* Every protected value, including history and custom strings, shares one
 * stream in document order. Never skip a group just because it isn't listed. */
static void protected_values(xmlNode *node, Stream *s, bool encode)
{
    for (;node;node=node->next) {
        if (node->type!=XML_ELEMENT_NODE) continue;
        xmlChar *flag=xmlGetProp(node,BAD_CAST "Protected");
        bool protect=flag && !xmlStrcasecmp(flag,BAD_CAST "True");
        if (flag && !protect && xmlStrcasecmp(flag,BAD_CAST "False"))
            fail("unsupported Protected attribute");
        xmlFree(flag);
        if (!protect) {
            protected_values(node->children,s,encode);
            continue;
        }
        for (xmlNode *c=node->children;c;c=c->next)
            if (c->type!=XML_TEXT_NODE && c->type!=XML_CDATA_SECTION_NODE)
                fail("unsupported nested protected data");
        Byte *p=xmlNodeGetContent(node);
        if (!p) fail("could not read protected value");
        size_t n=encode?strlen((char *)p):decode(p);
        stream_xor(s,p,n); p[n]=0;
        if (!encode && (memchr(p,0,n) || !xmlCheckUTF8(p)))
            fail("non-text protected field is unsupported");
        char *out=encode?b64(p,n):(char *)p;
        xmlNodeSetContent(node,NULL);
        if (*out && !xmlAddChild(node,xmlNewText(BAD_CAST out))) fail("XML allocation failed");
        if (encode) free(out);
        explicit_bzero(p,n); xmlFree(p);
    }
}

static void inner(Database *db, Span s)
{
    Span key={0};
    uint32_t type=0;
    for (;;) {
        Byte id=byte(&s);
        Span v=field(&s);
        if (!id && !v.n) break;
        if (id==1 && !type) type=value32(v);
        else if (id==2 && !key.p) key=v;
        else if (id==3 && v.n && v.p[0]<=1) record(&db->binaries,3,v.p,v.n);
        else fail("unsupported or duplicate inner header field %u",id);
    }
    if (!key.n || !type) fail("missing inner stream parameters");
    parse_tree(db,s);
    Stream stream={0};
    stream_init(&stream,type,key);
    protected_values(xmlDocGetRootElement(db->doc),&stream,false);
    EVP_CIPHER_CTX_free(stream.cha);
    explicit_bzero(&stream,sizeof stream);
}

bool unlock(Database *db, const char *path, Session *session)
{
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) syserr(path);
    if (fstat(fd,&db->initial) || !S_ISREG(db->initial.st_mode)) fail("expected regular KDBX file");
    Buf file=read_fd(fd,LIMIT);
    close(fd);
    Span s={file.p,file.n};
    if (memcmp(take(&s,8).p,magic,8)) fail("not a KeePass KDBX database");
    db->version=u32(&s);
    if (db->version!=0x40000 && db->version!=0x40001)
        fail("only KDBX 4.0 and 4.1 are supported");
    Span h[13]={0};
    for (;;) {
        Byte id=byte(&s);
        Span v=field(&s);
        if (id>=13 || h[id].p) fail("unsupported or duplicate header field %u",id);
        h[id]=v;
        if (!id) {
            if (v.n && (v.n!=4 || memcmp(v.p,"\r\n\r\n",4))) fail("bad header terminator");
            break;
        }
        if (id==1 || id==12) record(&db->extra,id,v.p,v.n);
        else if (id!=2 && id!=3 && id!=4 && id!=7 && id!=11)
            fail("unsupported KDBX header field %u",id);
    }
    Span header={file.p,file.n-s.n};
    Byte hash[32];
    if (!SHA256(header.p,header.n,hash) || CRYPTO_memcmp(hash,take(&s,32).p,32))
        fail("corrupt KDBX header");
    if (h[2].n!=16 || h[4].n!=32 || value32(h[3])>1) fail("invalid cipher, seed or compression");
    if (!memcmp(h[2].p,cipher_id[1],16)) db->chacha=true;
    else if (memcmp(h[2].p,cipher_id[0],16)) fail("unsupported outer cipher");
    if (h[7].n!=(db->chacha?12u:16u)) fail("invalid IV length");
    db->gzip=value32(h[3]);
    Span salt=parse_kdf(db,h[11]);
    Keys keys;
    derive(&keys,db->kdf,salt,h[4].p,session,hash,false);
    mac(&keys,UINT64_MAX,header,hash);
    if (CRYPTO_memcmp(hash,take(&s,32).p,32)) {
        explicit_bzero(&keys,sizeof keys);
        release(&file); release(&db->extra);
        *db=(Database){0};
        return false;
    }
    Buf body={0};
    for (uint64_t i=0;;i++) {
        Span expected=take(&s,32);
        Span data=field(&s);
        mac(&keys,i,data,hash);
        if (CRYPTO_memcmp(expected.p,hash,32)) fail("KDBX block authentication failed");
        if (!data.n) break;
        append(&body,data.p,data.n);
    }
    if (s.n || !body.n) fail("unexpected KDBX payload length");
    body=crypt_body(false,db->chacha,&keys,h[7].p,body);
    explicit_bzero(&keys,sizeof keys);
    release(&file);
    if (db->gzip) body=gzip_data(body,false);
    inner(db,(Span){body.p,body.n});
    release(&body);
    return true;
}

static Buf serialize(Database *db)
{
    Buf body={0};
    Byte secret[64];
    random_bytes(secret,64);
    rec32(&body,1,3);
    record(&body,2,secret,64);
    append(&body,db->binaries.p,db->binaries.n);
    record(&body,0,NULL,0);
    Stream stream={0};
    stream_init(&stream,3,(Span){secret,64});
    explicit_bzero(secret,64);
    protect_secrets(xmlDocGetRootElement(db->doc));
    protected_values(xmlDocGetRootElement(db->doc),&stream,true);
    EVP_CIPHER_CTX_free(stream.cha);
    xmlChar *xml=NULL; int len=0;
    xmlDocDumpMemoryEnc(db->doc,&xml,&len,"UTF-8");
    if (!xml || len<=0) fail("could not serialize XML");
    append(&body,xml,len);
    explicit_bzero(xml,len); xmlFree(xml);
    return db->gzip?gzip_data(body,true):body;
}

void save(Database *db, const char *path, Session *session, bool create)
{
    Buf file={0};
    Byte seed[32], salt[32], iv[16], hash[32];
    random_bytes(seed,32); random_bytes(iv,16); random_bytes(salt,32);
    append(&file,magic,8); put32(&file,db->version);
    record(&file,2,cipher_id[db->chacha],16);
    rec32(&file,3,db->gzip);
    record(&file,4,seed,32);
    record(&file,7,iv,db->chacha?12:16);
    kdf_header(&file,db->kdf,salt);
    append(&file,db->extra.p,db->extra.n);
    record(&file,0,"\r\n\r\n",4);
    Keys keys;
    if (!SHA256(file.p,file.n,hash)) fail("header digest failed");
    derive(&keys,db->kdf,(Span){salt,32},seed,session,hash,true);
    size_t header_size=file.n;
    append(&file,hash,32);
    mac(&keys,UINT64_MAX,(Span){file.p,header_size},hash);
    append(&file,hash,32);
    Buf body=crypt_body(true,db->chacha,&keys,iv,serialize(db));
    explicit_bzero(keys.enc,32);
    Span rest={body.p,body.n};
    for (uint64_t i=0;;i++) {
        Span part=take(&rest,rest.n>1048576?1048576:rest.n);
        mac(&keys,i,part,hash);
        append(&file,hash,32); put32(&file,part.n); append(&file,part.p,part.n);
        if (!part.n) break;
    }
    explicit_bzero(&keys,sizeof keys);
    release(&body);
    int fd=-1;
    if (!create) {
        fd=open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if (fd<0 || flock(fd,LOCK_EX|LOCK_NB)) syserr("cannot lock database for writing");
    }
    commit(path,file,create?NULL:&db->initial,create);
    if (fd>=0) close(fd);
    release(&file);
}
