/* Read-only OTP probe. Runs as the hijacked Odin send callback.
 *
 * It never writes OTP and never flashes. It reports, on screen and in
 * response[1]:
 *   - the fused bitmap bits for KEY1 (0x1), USE_KEY1 (0x2),
 *     KEY2 (0x16) and USE_KEY2 (0x17);
 *   - the whole 256-bit fused map, so every programmed id is visible.
 *
 * The map at 0xf4ce16d0 is one bit per OTP id (otp_get_bit does
 * bitmap[id/64] >> (id%64)), filled at boot from the OTP info struct.
 * display_dmc_screen itself calls otp_get_bit(0x16) to ask "is KEY2
 * fused?", so bit 0x16 is the authoritative KEY2-programmed flag.
 *
 * A stock device must show KEY2 and USE_KEY2 clear. If KEY2 is already
 * fused, do not fuse again: the key would not match and the boot chain
 * would reject the re-signed BL.
 */
#include "../loader_profile.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;

#define WHITE 0xFFFFFFU
#define GREEN 0x40FF40U
#define RED 0xFF3030U
#define YELLOW 0xFFFF40U

#define send_response ((u32 (*)(void *, u32))SEND_CALLBACK_DEFAULT)
#define screen_cursor ((u32 (*)(void))SCREEN_CURSOR)
#define screen_printf ((void (*)(u32, u32, u32, u32, const char *, ...))SCREEN_PRINTF)
#define display_update ((void (*)(void))DISPLAY_UPDATE)
#define otp_bit ((u32 (*)(u32))0xf48a2608U)
#define OTP_MAP ((const volatile u32 *)0xf4ce16d0U)

static void cache(void *pointer, u32 size)
{
    u64 ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    u64 line = 4ULL << ((ctr >> 16) & 15);
    u64 end = (u64)pointer + size;
    u64 address = (u64)pointer & -line;
    while (address < end) {
        __asm__ volatile("dc civac, %0" : : "r"(address) : "memory");
        address += line;
    }
    __asm__ volatile("dsb sy\nisb" : : : "memory");
}

static void line(u32 *y, u32 color, const char *text)
{
    screen_printf(20, *y, color, 0, "%s", text);
    display_update();
    *y += 32;
}

static void bits(u32 *y, u32 color, const char *label, u32 id)
{
    u32 v = otp_bit(id);
    screen_printf(20, *y, color, 0, "%s bit %02x = %u", label, id, v);
    display_update();
    *y += 32;
}

/* Dump the whole 256-bit fused map, 4 words per line. */
static void mapdump(u32 *y, u32 color)
{
    for (u32 row = 0; row != 2; ++row) {
        const volatile u32 *m = OTP_MAP + row * 4;
        screen_printf(20, *y, color, 0, "map %08x %08x %08x %08x",
                      m[0], m[1], m[2], m[3]);
        display_update();
        *y += 32;
    }
}

__attribute__((used)) u32 start_impl(void *response, u32 response_size)
{
    *(volatile u64 *)SEND_CALLBACK = SEND_CALLBACK_DEFAULT;

    u32 y = screen_cursor();
    line(&y, WHITE, "OTP PROBE (read-only)");

    bits(&y, WHITE, "KEY1", 0x1);
    bits(&y, WHITE, "USE1", 0x2);
    bits(&y, WHITE, "KEY2", 0x16);
    bits(&y, WHITE, "USE2", 0x17);

    mapdump(&y, WHITE);

    /* The only irreversible decision is whether KEY2 is still blank.
     * KEY1/USE1 are printed for context; a stock phone normally shows
     * KEY1 fused and USE1 set, but the fuse step only needs KEY2 clear. */
    u32 k2 = otp_bit(0x16);
    u32 u2 = otp_bit(0x17);
    u32 status;
    if (!k2 && !u2) {
        line(&y, GREEN, "VERDICT: KEY2 BLANK, SAFE TO FUSE");
        status = RESULT_OK;
    } else if (k2) {
        line(&y, YELLOW, "VERDICT: KEY2 ALREADY FUSED - DO NOT FUSE");
        status = 0xE0000002U;
    } else {
        line(&y, RED, "VERDICT: USE2 SET WITHOUT KEY2 - DO NOT FUSE");
        status = 0xE0000003U;
    }

    ((u32 *)response)[1] = status;
    cache(response, response_size);
    return send_response(response, response_size);
}
