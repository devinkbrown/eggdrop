# Zigdrop C Module Compatibility SDK

Zigdrop ships pure-Zig implementations of all 23 built-in Eggdrop modules, plus a zero-legacy-dependency C-ABI compatibility SDK so existing custom/third-party Eggdrop C modules compile and load directly without keeping legacy Eggdrop C core sources or `libop`.

## Layout

- `zig/compat/include/eggdrop/compat.h` — Self-contained Eggdrop C ABI types, constants, structs (`struct dcc_t`, `cmd_t`, `tcl_ints`, `tcl_strings`, `module_entry`, `eggdrop_api_t`), and `Function *global[0..342]` dispatch macros.
- Forwarding headers in `zig/compat/include/` (`src/mod/module.h`, `src/mod/modvals.h`, `src/tandem.h`, `src/users.h`, `src/chan.h`, `eggdrop/module.h`, `module.h`) so legacy modules using `#include "src/mod/module.h"` compile unmodified.
- `zig/modules/` — Drop-in folder for legacy or custom `.c` modules (`<name>.c` or `<mod>/<name>.c`). Everything in `zig/modules/` is automatically discovered and compiled to `zig-out/modules/<name>.so`.

## Building Drop-In & External Modules

From `/home/kain/eggdrop/zig`:

```sh
# Compile all modules under zig/modules/ -> zig-out/modules/*.so
zig build modules

# Also import and compile external legacy C module(s) from any path:
zig build modules -Dmodule=/path/to/my_module.c
```

Both `zig build` and `zig build modules` output `.so` plugins into `zig/zig-out/modules/`.

See [`../../doc/MODULES.md`](../../doc/MODULES.md) for the full Zigdrop module & C-ABI architecture reference.

## Loading in Zigdrop Config

In `.toml` or legacy `.conf`:

```toml
[modules]
mod_path = "zig-out/modules"
load = ["woobie.so", "custom_compat_example.so"]
```

Or bare name when `mod_path` points to `zig-out/modules` (note: passing `woobie.so` explicitly loads the compiled C `.so`, whereas bare `woobie` selects the built-in pure-Zig module first).
