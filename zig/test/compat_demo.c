// Minimal realistic third-party Eggdrop C module exercising `Function *global`
// (`src/mod/module.h` ABI) to verify Zigdrop's C-ABI `.so` compatibility layer.

#include <stddef.h>

typedef void (*Function)(void);

typedef struct {
    const char *name;
    const char *flags;
    Function func;
    const char *funcname;
} cmd_t;

static const Function *global = NULL;

static int cdemo_expmem(void) {
    return 64;
}

static void cdemo_report(int idx, int details) {
    typedef void (*dprintf_fn)(int, const char *, ...);
    dprintf_fn dp = (dprintf_fn)global[69];
    if (dp && details) {
        dp(idx, "    compat_demo C module active\n");
    }
}

static int cmd_cdemo(void *u, int idx, char *par) {
    typedef void (*dprintf_fn)(int, const char *, ...);
    typedef const char *(*getvar_fn)(const char *, char *, size_t);
    dprintf_fn dp = (dprintf_fn)global[69];
    getvar_fn gv = (getvar_fn)global[339];
    char tag_buf[64];
    const char *tag = gv ? gv("cdemo_tag", tag_buf, sizeof(tag_buf)) : "none";
    (void)u;
    if (dp) {
        dp(idx, "CDEMO_OK tag=%s par=%s\n", tag ? tag : "", par ? par : "");
    }
    return 1;
}

static cmd_t mydcc[] = {
    { "cdemo", "-", (Function)cmd_cdemo, NULL },
    { NULL, NULL, NULL, NULL }
};

static char *cdemo_close(void) {
    typedef int (*rem_builtins_fn)(void *, cmd_t *);
    typedef int (*undepend_fn)(const char *);
    rem_builtins_fn rem = (rem_builtins_fn)global[13];
    undepend_fn undep = (undepend_fn)global[7];
    if (rem) rem(*(void **)global[174], mydcc);
    if (undep) undep("compat_demo");
    return NULL;
}

static Function cdemo_table[] = {
    NULL,                      // MODCALL_START
    (Function)cdemo_close,     // MODCALL_CLOSE
    (Function)cdemo_expmem,    // MODCALL_EXPMEM
    (Function)cdemo_report,    // MODCALL_REPORT
};

__attribute__((visibility("default")))
char *compat_demo_start(const Function *global_funcs) {
    typedef int (*reg_fn)(const char *, Function *, int, int);
    typedef void *(*depend_fn)(const char *, const char *, int, int);
    typedef int (*add_builtins_fn)(void *, cmd_t *);
    typedef int (*setvar_fn)(const char *, const char *);
    typedef void (*putlog_fn)(int, const char *, const char *, ...);

    global = global_funcs;

    reg_fn mreg = (reg_fn)global[4];
    depend_fn mdep = (depend_fn)global[6];
    add_builtins_fn addb = (add_builtins_fn)global[12];
    setvar_fn sv = (setvar_fn)global[338];
    putlog_fn pl = (putlog_fn)global[197];

    if (!mreg || !mreg("compat_demo", cdemo_table, 1, 2)) {
        return "compat_demo failed to register";
    }
    if (!mdep || !mdep("compat_demo", "woobie", 1, 0)) {
        return "compat_demo requires woobie";
    }
    if (addb) {
        addb(*(void **)global[174], mydcc);
    }
    if (sv) {
        sv("cdemo_tag", "zigdrop_c_abi");
    }
    if (pl) {
        pl(1, "*", "compat_demo loaded via Zigdrop C ABI");
    }
    return NULL;
}
