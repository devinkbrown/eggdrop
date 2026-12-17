/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * zig/modules/custom_compat_example.c
 *
 * Example custom third-party Eggdrop module written against Zigdrop's
 * self-contained C-ABI compatibility SDK (`#include "eggdrop/module.h"`).
 * Demonstrates:
 *   - module_register / module_depend(MODULE_NAME, "eggdrop", 108, 0)
 *   - egg_check_api(global, 342)
 *   - add_builtins(H_dcc, ...) & dcc[idx].nick & dprintf & putlog
 *   - add_tcl_ints / add_tcl_strings / notcl_setvar / notcl_getvar / egg_eval
 *   - add_hook(HOOK_MINUTELY, ...) & nmalloc / nfree
 *   - Clean unregister & memory release on CLOSE
 */

#define MODULE_NAME "custom_compat_example"
#include "eggdrop/module.h"

static Function *global = nullptr;

static int cmod_counter = 42;
static char cmod_greeting[64] = "hello-from-c";
static char *cmod_heap_note = nullptr;
static int cmod_minutely_ticks = 0;

static void cmod_on_minutely(void) {
  cmod_minutely_ticks++;
  putlog(LOG_MISC, "*", "custom_compat_example minutely tick=%d counter=%d",
         cmod_minutely_ticks, cmod_counter);
}

static int cmod_expmem(void) {
  return cmod_heap_note ? (int)(strlen(cmod_heap_note) + 1) : 0;
}

static void cmod_report(int idx, int details) {
  if (details) {
    dprintf(idx, "    custom_compat_example: counter=%d ticks=%d mem=%dB\n",
            cmod_counter, cmod_minutely_ticks, cmod_expmem());
  }
}

static int cmd_cmod(struct userrec *u, int idx, char *par) {
  char buf[128];
  const char *val = notcl_getvar("cmod_tag", buf, sizeof(buf));
  (void)u;
  putlog(LOG_CMDS, "*", "#%s# cmod %s", dcc[idx].nick, par ? par : "");
  dprintf(idx, "CMOD_OK nick=%s tag=%s greeting=%s counter=%d par=%s\n",
          dcc[idx].nick,
          val ? val : "none",
          cmod_greeting,
          cmod_counter,
          par ? par : "");
  return 1;
}

static cmd_t mydcc[] = {
  { "cmod", "-", (IntFunc)cmd_cmod, nullptr },
  { nullptr, nullptr, nullptr, nullptr }
};

static tcl_ints myints[] = {
  { "cmod-counter", &cmod_counter, 0 },
  { "cmod-ticks", &cmod_minutely_ticks, 1 },
  { nullptr, nullptr, 0 }
};

static tcl_strings mystrings[] = {
  { "cmod-greeting", cmod_greeting, sizeof(cmod_greeting) - 1, 0 },
  { nullptr, nullptr, 0, 0 }
};

static char *custom_compat_example_close(void) {
  del_hook(HOOK_MINUTELY, cmod_on_minutely);
  rem_builtins(H_dcc, mydcc);
  rem_tcl_ints(myints);
  rem_tcl_strings(mystrings);
  if (cmod_heap_note) {
    nfree(cmod_heap_note);
    cmod_heap_note = nullptr;
  }
  module_undepend(MODULE_NAME);
  return nullptr;
}

EXPORT_SCOPE char *custom_compat_example_start(Function *global_funcs);

static Function cmod_table[] = {
  (Function)custom_compat_example_start,
  (Function)custom_compat_example_close,
  (Function)cmod_expmem,
  (Function)cmod_report,
};

char *custom_compat_example_start(Function *global_funcs) {
  const char *api_err;
  global = global_funcs;

  api_err = egg_check_api(global_funcs, 342);
  if (api_err)
    return (char *)api_err;

  module_register(MODULE_NAME, cmod_table, 1, 0);
  if (!module_depend(MODULE_NAME, "eggdrop", 108, 0)) {
    module_undepend(MODULE_NAME);
    return "This module requires Eggdrop/Zigdrop 1.8.0+ ABI.";
  }

  cmod_heap_note = nstrdup("custom_compat_example initialized");
  add_tcl_ints(myints);
  add_tcl_strings(mystrings);
  add_builtins(H_dcc, mydcc);
  add_hook(HOOK_MINUTELY, cmod_on_minutely);

  notcl_setvar("cmod_tag", "zigdrop_sdk_v1");
  (void)egg_eval("set cmod_eval_ran 1");
  putlog(LOG_MISC, "*", "custom_compat_example loaded via Zigdrop C SDK");
  return nullptr;
}
