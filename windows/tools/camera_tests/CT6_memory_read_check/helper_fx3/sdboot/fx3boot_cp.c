/*
 * fx3boot_cp: coprocessor transfers for a program outside the camera application (FX3 7.02 loader).
 *
 * Provides _Z9dmm_allocjPj, _Z8dmm_freej, and sen_dma_transfer under soname libsencore.so using FX3 7.02
 * libosal_uipc.so queues (0x0061003c DMM, 0x928a0770 cache) and /dev/pcidma ioctl 0x40185001 (verified in
 * FX3 7.02 libsencore.so at 0xecd0, 0xeed4, 0x13a30, 0x13c24).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

extern int osal_dynamic_id(int op, int kind, unsigned long id_or_pointer);
extern int osal_valloc_msg_wait(u32 queue, void **msg, u32 size, int wait);
extern void osal_set_msg_src(void *msg, u32 source);
extern int osal_snd_msg(u32 queue, void *msg);
extern int osal_snd_sync_msg(u32 queue, void *msg);
extern int osal_rcv_msg_tmo(u32 queue, void **msg, u32 ms);
extern int osal_free_msg(u32 queue, void *msg);

extern int open(const char *path, int flags, ...);
extern int close(int fd);
extern long write(int fd, const void *buf, unsigned long n);
extern int ioctl(int fd, unsigned long request, ...);

#define Q_DMM 0x0061003cU
#define Q_CACHE 0x928a0770U
#define PCIDMA_TRANSFER 0x40185001UL
#define LOG "/tmp_wbshd/fx3boot.log"

static void say(const char *what, long v)
{
    char line[96]; unsigned n = 0;
    static const char head[] = "fx3boot_cp: ";
    for (unsigned i = 0; head[i]; i++) line[n++] = head[i];
    for (unsigned i = 0; what[i] && n < 70; i++) line[n++] = what[i];
    line[n++] = ' ';
    unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    char t[20]; unsigned k = 0;
    do { t[k++] = (char)('0' + u % 10); u /= 10; } while (u);
    if (v < 0) line[n++] = '-';
    while (k) line[n++] = t[--k];
    line[n++] = '\n';
    int fd = open(LOG, 02101, 0600);
    if (fd >= 0) { write(fd, line, n); close(fd); }
}

u64 fx3boot_dmm_alloc(u32 size, u32 *handle) __asm__("_Z9dmm_allocjPj");
u64 fx3boot_dmm_alloc(u32 size, u32 *handle)
{
    u32 reply_q = 0;
    void *msg = 0, *rep = 0;
    u64 phys = 0;
    int r = osal_dynamic_id(0x2a, 0x3d, (unsigned long)&reply_q);
    if (r) { say("dmm_alloc: no reply queue", r); return 0; }
    r = osal_valloc_msg_wait(Q_DMM, &msg, 0x28, 1);
    if (r) say("dmm_alloc: no message", r);
    else {
        u8 *m = msg;
        osal_set_msg_src(msg, reply_q);
        *(u16 *)(m + 0) = 0x20;
        *(u16 *)(m + 0x16) = 1;
        *(u32 *)(m + 4) = 0x192;
        *(u16 *)(m + 0x14) = (u16)size;
        *(u32 *)(m + 0xc) = 10000;
        r = osal_snd_msg(Q_DMM, msg);
        if (r) { say("dmm_alloc: send failed", r); osal_free_msg(Q_DMM, msg); }
        else if ((r = osal_rcv_msg_tmo(reply_q, &rep, 10000)) != 0) say("dmm_alloc: no reply", r);
        else {
            const u8 *p = rep;
            short err = *(const short *)(p + 2);
            if (err) say("dmm_alloc: the memory manager answered", err);
            else if (*(const u32 *)(p + 0x20) < size) say("dmm_alloc: buffer smaller than asked", (long)*(const u32 *)(p + 0x20));
            else { *handle = *(const u32 *)(p + 0xc); phys = *(const u64 *)(p + 0x18); }
            osal_free_msg(reply_q, rep);
        }
    }
    osal_dynamic_id(0x4a, 0, reply_q);
    return phys;
}

void fx3boot_dmm_free(u32 handle) __asm__("_Z8dmm_freej");
void fx3boot_dmm_free(u32 handle)
{
    u32 reply_q = 0;
    void *msg = 0, *rep = 0;
    int r = osal_dynamic_id(0x2a, 0x3d, (unsigned long)&reply_q);
    if (r) { say("dmm_free: no reply queue", r); return; }
    r = osal_valloc_msg_wait(Q_DMM, &msg, 0x28, 1);
    if (r) say("dmm_free: no message", r);
    else {
        u8 *m = msg;
        osal_set_msg_src(msg, reply_q);
        *(u16 *)(m + 0) = 0x23;
        *(u32 *)(m + 8) = handle;
        *(u16 *)(m + 0x16) = 2;
        r = osal_snd_msg(Q_DMM, msg);
        if (r) { say("dmm_free: send failed", r); osal_free_msg(Q_DMM, msg); }
        else if ((r = osal_rcv_msg_tmo(reply_q, &rep, 10000)) != 0) say("dmm_free: no reply", r);
        else {
            short err = *(const short *)((const u8 *)rep + 2);
            if (err) say("dmm_free: the memory manager answered", err);
            osal_free_msg(reply_q, rep);
        }
    }
    osal_dynamic_id(0x4a, 0, reply_q);
}

static int cache_cp(u32 dir, u64 addr, u32 size)
{
    void *msg = 0;
    int r = osal_valloc_msg_wait(Q_CACHE, &msg, 0x150, 1);
    if (r) { say("cache: no message", r); return -1; }
    u8 *m = msg;
    *(u16 *)(m + 0x26) = (u16)(dir != 0);
    *(u64 *)(m + 0x18) = addr;
    *(u32 *)(m + 0x20) = size;
    r = osal_snd_sync_msg(Q_CACHE, msg);
    if (r) say("cache: send failed", r);
    else if (m[1] != 1) { say("cache: the coprocessor answered", m[1]); r = -1; }
    osal_free_msg(Q_CACHE, msg);
    return r ? -1 : 0;
}

u32 sen_dma_transfer(u32 dir, u64 src, u64 dst, u32 size)
{
    struct { u8 zero, five, dir, pad; u32 size; u64 src, dst; } req;
    u64 cp = dir ? dst : src;
    if (cp >= 0xf0000000UL) { say("transfer: address >= 0xf0000000 not handled", 0); return (u32)-1; }
    if (cache_cp(dir, cp, size)) return (u32)-1;
    int fd = open("/dev/pcidma", 2);
    if (fd < 0) { say("transfer: /dev/pcidma could not be opened", fd); return (u32)fd; }
    req.zero = 0; req.five = 5; req.dir = (u8)dir; req.pad = 0;
    req.size = size; req.src = src; req.dst = dst;
    int r = ioctl(fd, PCIDMA_TRANSFER, &req);
    close(fd);
    if (r) say("transfer: ioctl answered", r);
    return (u32)r;
}
