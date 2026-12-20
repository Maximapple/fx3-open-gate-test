/* Generated for vnroff_fx3_v1. Do not edit. */
/* vnroff (video_nr_off) OFFLINE-EMULATED ONLY */
#define DESIGN_NAME "vnroff_fx3_v1"
#define ALL_PAGE_COUNT 2U
#define WRITE_PAGE_COUNT 2U
#define GUARD_COUNT 2U
#define WRITE_COUNT 2U
struct patch_guard { unsigned int addr; unsigned int len; const unsigned char *bytes; };
struct patch_write { unsigned int addr; unsigned int len; unsigned int page; const unsigned char *old_bytes; const unsigned char *new_bytes; };
static const unsigned int all_pages[ALL_PAGE_COUNT] = {
    0x00323000U, 0x006a9000U
};
static const unsigned int write_pages[WRITE_PAGE_COUNT] = {
    0x00323000U, 0x006a9000U
};
static const unsigned char g_0[24] = { 0x06, 0xe0, 0x00, 0x23, 0x13, 0x60, 0x4d, 0xf6, 0x40, 0x02, 0x90, 0xf8, 0x24, 0x00, 0x88, 0x50, 0x01, 0x20, 0xc1, 0xf8, 0x10, 0x09, 0x70, 0x47 };
static const unsigned char g_1[20] = { 0x1b, 0xf8, 0x00, 0x10, 0x03, 0x29, 0x80, 0xf0, 0x07, 0x81, 0xc8, 0x07, 0x00, 0xf0, 0x08, 0x81, 0x00, 0x20, 0x54, 0x21 };
static const unsigned char w_old_0[1] = { 0x88 };
static const unsigned char w_new_0[1] = { 0x8b };
static const unsigned char w_old_1[2] = { 0xc8, 0x07 };
static const unsigned char w_new_1[2] = { 0x01, 0x20 };
static const struct patch_guard patch_guards[GUARD_COUNT] = {
    { 0x006a9352U, 24U, g_0 },
    { 0x00323b00U, 20U, g_1 },
};
static const struct patch_write patch_writes[WRITE_COUNT] = {
    { 0x006a9360U, 1U, 1U, w_old_0, w_new_0 },
    { 0x00323b0aU, 2U, 0U, w_old_1, w_new_1 },
};
