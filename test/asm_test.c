#include "z80asm.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- Simple Host Symbol Table (Mirrors Debug Monitor Interface) --- */

#define MAX_TEST_SYMS 64

typedef struct {
    char     name[Z80ASM_MAX_TOKEN_LEN];
    uint16_t value;
    bool     used;
} sym_entry_t;

typedef struct {
    sym_entry_t entries[MAX_TEST_SYMS];
} sym_table_t;

static bool test_lookup_sym(const char* name, size_t len, uint16_t* value, void* user_ctx) {
    sym_table_t* tbl = (sym_table_t*)user_ctx;
    if (!tbl || !name || len == 0 || len >= Z80ASM_MAX_TOKEN_LEN) {
        return false;
    }

    for (size_t i = 0; i < MAX_TEST_SYMS; i++) {
        if (tbl->entries[i].used &&
            strlen(tbl->entries[i].name) == len &&
            strncmp(tbl->entries[i].name, name, len) == 0) {
            if (value) {
                *value = tbl->entries[i].value;
            }
            return true;
        }
    }
    return false;
}

static bool test_define_sym(const char* name, size_t len, uint16_t value, void* user_ctx) {
    sym_table_t* tbl = (sym_table_t*)user_ctx;
    if (!tbl || !name || len == 0 || len >= Z80ASM_MAX_TOKEN_LEN) {
        return false;
    }

    /* Update existing symbol if already defined */
    for (size_t i = 0; i < MAX_TEST_SYMS; i++) {
        if (tbl->entries[i].used &&
            strlen(tbl->entries[i].name) == len &&
            strncmp(tbl->entries[i].name, name, len) == 0) {
            tbl->entries[i].value = value;
            return true;
        }
    }

    /* Insert into first free slot */
    for (size_t i = 0; i < MAX_TEST_SYMS; i++) {
        if (!tbl->entries[i].used) {
            memcpy(tbl->entries[i].name, name, len);
            tbl->entries[i].name[len] = '\0';
            tbl->entries[i].value = value;
            tbl->entries[i].used = true;
            return true;
        }
    }
    return false;
}

/* --- Standalone Value Provider Stub (Implements num_t.h val_prvdr_fn) --- */

static unsigned long test_val_prvdr(const char* tkn, repsize_t sz, valstatus_t* status) {
    if (!tkn || *tkn == '\0') {
        if (status) *status = VP_INV_TOKEN;
        return 0;
    }

    char buf[Z80ASM_MAX_TOKEN_LEN];
    size_t len = strlen(tkn);
    if (len >= sizeof(buf)) {
        if (status) *status = VP_INV_TOKEN;
        return 0;
    }
    memcpy(buf, tkn, len + 1);

    int base = 10;
    const char* num_start = buf;

    if (len > 2 && buf[0] == '0' && (buf[1] == 'x' || buf[1] == 'X')) {
        base = 16;
        num_start = buf + 2;
    }
    else if (len > 1 && buf[0] == '$') {
        base = 16;
        num_start = buf + 1;
    }
    else if (len > 1 && buf[0] == '%') {
        base = 2;
        num_start = buf + 1;
    }
    else if (len > 1 && (buf[len - 1] == 'h' || buf[len - 1] == 'H') && isdigit((unsigned char)buf[0])) {
        base = 16;
        buf[len - 1] = '\0';
    }
    else if (len > 1 && (buf[len - 1] == 'b' || buf[len - 1] == 'B') &&
        (buf[0] == '0' || buf[0] == '1')) {
        base = 2;
        buf[len - 1] = '\0';
    }
    else if (!isdigit((unsigned char)buf[0])) {
     /* Identifier-like token that wasn't in the symbol table */
        if (status) *status = VP_TOKEN_UNKNOWN;
        return 0;
    }

    if (*num_start == '\0') {
        if (status) *status = VP_INV_TOKEN;
        return 0;
    }

    errno = 0;
    char* endptr = NULL;
    unsigned long val = strtoul(num_start, &endptr, base);
    if (errno != 0 || !endptr || *endptr != '\0') {
        if (status) *status = VP_INV_DIGIT;
        return 0;
    }

    if ((sz == RS_BYTE && val > 0xFFUL) ||
        (sz == RS_WORD && val > 0xFFFFUL)) {
        if (status) *status = VP_INV_SIZE;
        return 0;
    }

    if (status) *status = VP_OK;
    return val;
}

/* --- Test Helpers --- */

static const char* status_str(z80asm_status_t st) {
    switch (st) {
    case Z80ASM_OK:                 return "OK";
    case Z80ASM_EMPTY:              return "EMPTY";
    case Z80ASM_LABEL_ONLY:         return "LABEL_ONLY";
    case Z80ASM_ORG:                return "ORG";
    case Z80ASM_ERR_SYNTAX:         return "ERR_SYNTAX";
    case Z80ASM_ERR_UNKNOWN_MNEM:   return "ERR_UNKNOWN_MNEM";
    case Z80ASM_ERR_BAD_OPERAND:    return "ERR_BAD_OPERAND";
    case Z80ASM_ERR_OUT_OF_RANGE:   return "ERR_OUT_OF_RANGE";
    case Z80ASM_ERR_UNRESOLVED:     return "ERR_UNRESOLVED";
    case Z80ASM_ERR_SYM_TABLE:      return "ERR_SYM_TABLE";
    default:                        return "UNKNOWN";
    }
}

static void print_result(uint16_t pc, const char* line, z80asm_status_t st,
    const uint8_t* bytes, size_t len, const z80asm_stmt_t* stmt) {
    printf("%04X: ", pc);
    for (size_t i = 0; i < 4; i++) {
        if (i < len) {
            printf("%02X ", bytes[i]);
        }
        else {
            printf("   ");
        }
    }
    printf(" | %-16s | %s", status_str(st), line);
    if (stmt && stmt->label) {
        printf("  [label=%.*s]", (int)stmt->label_len, stmt->label);
    }
    printf("\n");
}

static int run_builtin_tests(void) {
    sym_table_t syms;
    memset(&syms, 0, sizeof(syms));

    z80asm_ctx_t ctx = {
        .pc = 0x1000,
        .val_prvdr = test_val_prvdr,
        .lookup_sym = test_lookup_sym,
        .define_sym = test_define_sym,
        .user_ctx = &syms
    };

    const char* lines[] = {
        "; Comment-only line",
        "   ",
        "0x2000:",
        "start:",
        "label1: xor a ; clear A and set flags",
        "0x2100: nop",
        "        nop",
        "        xor 0x55",
        "        xor $AA",
        "        xor 0FFH",
        "        xor %10100101",
        "        xor 0x1234",     /* Expect ERR_OUT_OF_RANGE */
        "        xor undef_sym",  /* Expect ERR_UNRESOLVED */
        "        bogus a, b"      /* Expect ERR_UNKNOWN_MNEM */
    };

    size_t count = sizeof(lines) / sizeof(lines[0]);
    for (size_t i = 0; i < count; i++) {
        uint8_t out[Z80ASM_MAX_BYTES] = { 0 };
        size_t out_len = 0;
        z80asm_stmt_t stmt;

        z80asm_status_t st = z80asm_assemble_line(lines[i], &ctx, out, &out_len, &stmt);
        print_result(ctx.pc, lines[i], st, out, out_len, &stmt);

        if (st == Z80ASM_OK) {
            ctx.pc = (uint16_t)(ctx.pc + out_len);
        }
    }

    uint16_t val = 0;
    if (test_lookup_sym("label1", 6, &val, &syms)) {
        printf("\nVerified symbol 'label1' = 0x%04X\n", val);
    }

    return 0;
}

int main(int argc, char** argv) {
    if (argc == 1) {
        return run_builtin_tests();
    }

    sym_table_t syms;
    memset(&syms, 0, sizeof(syms));

    z80asm_ctx_t ctx = {
        .pc = 0x0000,
        .val_prvdr = test_val_prvdr,
        .lookup_sym = test_lookup_sym,
        .define_sym = test_define_sym,
        .user_ctx = &syms
    };

    /* Interactive REPL mode: ./z80asmtest -i */
    if (argc == 2 && strcmp(argv[1], "-i") == 0) {
        char line[256];
        printf("Interactive Z80 single-line assembler (Ctrl+D to exit)\n");
        while (true) {
            printf("%04X> ", ctx.pc);
            fflush(stdout);
            if (!fgets(line, sizeof(line), stdin)) {
                break;
            }
            /* Strip trailing newline for display */
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) {
                line[--l] = '\0';
            }

            uint8_t out[Z80ASM_MAX_BYTES] = { 0 };
            size_t out_len = 0;
            z80asm_stmt_t stmt;
            z80asm_status_t st = z80asm_assemble_line(line, &ctx, out, &out_len, &stmt);
            print_result(ctx.pc, line, st, out, out_len, &stmt);
            if (st == Z80ASM_OK) {
                ctx.pc = (uint16_t)(ctx.pc + out_len);
            }
        }
        return 0;
    }

    /* Assemble each command-line argument as a sequential line */
    for (int i = 1; i < argc; i++) {
        uint8_t out[Z80ASM_MAX_BYTES] = { 0 };
        size_t out_len = 0;
        z80asm_stmt_t stmt;
        z80asm_status_t st = z80asm_assemble_line(argv[i], &ctx, out, &out_len, &stmt);
        print_result(ctx.pc, argv[i], st, out, out_len, &stmt);
        if (st == Z80ASM_OK) {
            ctx.pc = (uint16_t)(ctx.pc + out_len);
        }
    }

    return 0;
}
