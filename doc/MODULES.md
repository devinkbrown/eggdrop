# Modules & C-ABI Compatibility SDK

## 1. Built-in Pure-Zig Modules (23 Modules)

All 23 shipping Eggdrop modules are built into Zigdrop in pure Zig (`zig/src/mod/core_mods.zig`, `zig/src/mod/utility_mods.zig`):

- **Core / Security / Networking (`core_mods.zig`)**: `blowfish`, `pbkdf2`, `channels`, `server`, `irc`, `share`, `dns`, `python`, `twitch`, `webui`
- **Utility / Partyline / Transfer (`utility_mods.zig`)**: `ctcp`, `console`, `notes`, `seen`, `assoc`, `uptime`, `ident`, `woobie`, `msgcounter`, `compress`, `transfer`, `filesys`, `wire`

Load them by name in `[modules] load = [...]` or `loadmodule <name>`. Dependencies (e.g. `irc` depending on `server` and `channels`) are resolved and enforced automatically during load and unload.

## 2. Standalone C-ABI Compatibility SDK (`zig/compat/`)

Existing custom or third-party C Eggdrop modules can be imported, compiled with `zig build modules`, and dynamically loaded into Zigdrop via `dlopen` (`zig/src/mod/compat.zig`) — with zero dependency on legacy Eggdrop C core sources, `libop`, or `libtcl`.

### Header SDK (`zig/compat/include/`)

- [`zig/compat/include/eggdrop/compat.h`](../zig/compat/include/eggdrop/compat.h): Self-contained Eggdrop 1.10 C ABI definitions (`Function *global[0..342]`, `struct dcc_t` with compile-time `_Static_assert` checks matching 472-byte LP64 layout, `cmd_t`, `tcl_ints`, `tcl_strings`, `module_entry`, `eggdrop_api_t`, `EGG_API_VERSION = 1`).
- Forwarding headers (`src/mod/module.h`, `src/mod/modvals.h`, `src/tandem.h`, `src/users.h`, `src/chan.h`, `eggdrop/module.h`, `module.h`) allow unmodified `#include "src/mod/module.h"` modules to compile directly.

### Building Drop-In & External C Modules

1. Place custom `.c` files under [`zig/modules/`](../zig/modules/) (or `<subdir>/*.c`), or pass `-Dmodule=/path/to/mod.c`:
   ```sh
   cd zig
   zig build modules
   zig build modules -Dmodule=/path/to/custom_mod.c
   ```
2. Compiled shared objects are installed to `zig/zig-out/modules/<name>.so`.
3. Included examples:
   - [`zig/modules/woobie.c`](../zig/modules/woobie.c): Unmodified upstream Eggdrop `woobie.c` reference module (`module_depend(MODULE_NAME, "eggdrop", 108, 0)`, `H_dcc`, `dcc[idx].nick`, `putlog`, `dprintf`).
   - [`zig/modules/custom_compat_example.c`](../zig/modules/custom_compat_example.c): SDK showcase exercising `egg_check_api`, `add_builtins`, `add_tcl_ints`, `add_tcl_strings`, `add_hook(HOOK_MINUTELY, ...)`, `notcl_setvar`/`notcl_getvar`, `egg_eval`, and `nmalloc`/`nfree`.

### Loading C `.so` Modules

Pass `<name>.so` (or path) in `[modules] load = ["woobie.so"]` or `loadmodule woobie.so` with `mod_path = "zig/zig-out/modules"`. Passing `"woobie.so"` explicitly loads the dynamic C module instead of the built-in pure-Zig `woobie` module.
