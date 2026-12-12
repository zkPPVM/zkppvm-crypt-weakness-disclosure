/* Oracle: run a program ELF under rv32emu with a0..a3 and optional public input x,
 * then print the generic output buffer selected by a0/a1/a7. */
#include <rv32emu.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static int parse_args(const char *s, uint32_t *args, int max)
{
    int n = 0;
    while (n < max && *s) {
        args[n++] = (uint32_t) strtoul(s, (char **) &s, 0);
        if (*s == ',') s++;
        else break;
    }
    return n;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s prog.elf a0[,a1,a2,a3] [public_word,...]\n", argv[0]);
        return 2;
    }
    uint32_t args[4] = {0,0,0,0};
    parse_args(argv[2], args, 4);

    rv32emu_options_t opt;
    rv32emu_options_init(&opt);
    rv32emu_t *emu = NULL;
    rv32emu_status_t st = rv32emu_create(argv[1], &opt, &emu);
    if (st != RV32EMU_OK) { fprintf(stderr, "create: %s\n", rv32emu_status_string(st)); return 1; }

    if (argc >= 4) {
        size_t cap = 4096, n = 0;
        uint32_t *pub = malloc(cap * sizeof(uint32_t));
        if (!pub) { fprintf(stderr, "malloc failed\n"); return 1; }
        const char *s = argv[3];
        while (*s) {
            if (n == cap) { cap *= 2; uint32_t *p = realloc(pub, cap * sizeof(uint32_t)); if (!p) return 1; pub = p; }
            pub[n++] = (uint32_t) strtoul(s, (char **) &s, 0);
            if (*s == ',') s++;
            else break;
        }
        st = rv32emu_write_memory(emu, 0x10000, pub, n * sizeof(uint32_t));
        free(pub);
        if (st != RV32EMU_OK) { fprintf(stderr, "write x: %s\n", rv32emu_status_string(st)); return 1; }
    }

    for (unsigned r = 10; r <= 13; r++) rv32emu_set_reg(emu, r, args[r - 10]);
    rv32emu_set_reg(emu, 2, 0xFFFFC);

    unsigned long budget = 0;
    while ((st = rv32emu_step(emu, 100000)) == RV32EMU_OK) {
        budget += 100000;
        if (budget > 50000000UL) { fprintf(stderr, "budget exceeded\n"); return 3; }
    }
    int code = 0; rv32emu_exit_code(emu, &code);

    /* Register dump for the ISA/control-flow differential tests. */
    for (unsigned r = 0; r < 32; r++) { uint32_t v; rv32emu_get_reg(emu, r, &v); printf("%u ", v); }
    printf("\n");
    printf("%u %u %u %u\n",
        ({uint32_t v; rv32emu_get_reg(emu, 10, &v); v;}),
        ({uint32_t v; rv32emu_get_reg(emu, 11, &v); v;}),
        ({uint32_t v; rv32emu_get_reg(emu, 12, &v); v;}),
        ({uint32_t v; rv32emu_get_reg(emu, 13, &v); v;}));

    /* Generic output ABI: a0=ptr, a1=word count, a7=93. */
    uint32_t ptr = 0, len = 0, marker = 0;
    rv32emu_get_reg(emu, 10, &ptr);
    rv32emu_get_reg(emu, 11, &len);
    rv32emu_get_reg(emu, 17, &marker);
    printf("y:");
    if (marker == 93 && len <= 0x3B000) {
        uint32_t *buf = malloc((size_t) len * sizeof(uint32_t));
        if (!buf) { fprintf(stderr, "malloc failed\n"); return 1; }
        st = rv32emu_read_memory(emu, ptr, buf, (size_t) len * sizeof(uint32_t));
        if (st != RV32EMU_OK) { fprintf(stderr, "read output: %s\n", rv32emu_status_string(st)); free(buf); return 1; }
        for (uint32_t i = 0; i < len; i++) printf(" %u", buf[i]);
        free(buf);
    }
    printf("\n");

    (void) code;
    rv32emu_destroy(emu);
    return 0;
}
