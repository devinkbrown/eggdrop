/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * zig/compat/include/eggdrop/compat.h
 *
 * Self-contained Eggdrop C Module Compatibility SDK for Zigdrop.
 * Zero dependency on legacy Eggdrop C sources, libop, autoconf config.h, or libtcl.
 *
 * Drop legacy .c modules into zig/modules/ (or pass -Dmodule=/path/to/mod.c) and
 * compile them directly with `zig build modules` for 1:1 Eggdrop `Function *global`
 * ABI compatibility in Zigdrop.
 */

#ifndef _ZIGDROP_COMPAT_H
#define _ZIGDROP_COMPAT_H

#ifndef _GNU_SOURCE
#  define _GNU_SOURCE
#endif

#include <ctype.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L)
#  ifndef nullptr
#    define nullptr NULL
#  endif
#endif

#ifndef EGG_VERSION
#  define EGG_VERSION 1100100
#endif

#define EGG_IS_MIN_VER(ver) ((ver) <= EGG_VERSION)
#define EGG_IS_MAX_VER(ver) ((ver) >= EGG_VERSION)

#if defined(__GNUC__) || defined(__clang__)
#  define EXPORT_SCOPE __attribute__((visibility("default")))
#  define ATTRIBUTE_FORMAT(type, sidx, farg) __attribute__((format(type, sidx, farg)))
#else
#  define EXPORT_SCOPE
#  define ATTRIBUTE_FORMAT(type, sidx, farg)
#endif

#ifndef HAVE_STRLCPY
#  define HAVE_STRLCPY 1
#endif

#ifndef HAVE_EXPLICIT_BZERO
#  define HAVE_EXPLICIT_BZERO 1
#endif

/* =========================================================================
 * Core Sizes & Limits (matches Eggdrop 1.10 ABI)
 * ========================================================================= */
#define CHANNELLEN  200
#define HANDLEN     32
#define NICKMAX     32
#define USERLEN     10
#define HOSTMAX     63
#define UHOSTMAX    (291 + NICKMAX)
#define DIRMAX      512
#define LOGLINEMAX  9000
#define READMAX     16384
#define NICKLEN     (NICKMAX + 1)
#define UHOSTLEN    (UHOSTMAX + 1)
#define DIRLEN      (DIRMAX + 1)
#define LOGLINELEN  (LOGLINEMAX + 1)
#define NOTENAMELEN ((HANDLEN * 2) + 1)
#define PASSWORDMAX 30
#define PASSWORDLEN (PASSWORDMAX + 1)
#define RANDOM_MAX  0x7FFFFFFF

#ifndef IPV6
#  define IPV6 1
#endif
#ifndef TLS
#  define TLS 1
#endif

#define EGG_INET_ADDRSTRLEN INET6_ADDRSTRLEN

/* =========================================================================
 * Function Table Types
 * ========================================================================= */
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wstrict-prototypes"
#endif
typedef intptr_t (*Function)();
typedef int (*IntFunc)();
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic pop
#endif

typedef uint32_t IP;

typedef void Tcl_Interp;
typedef void *ClientData;

#define TCL_OK       0
#define TCL_ERROR    1
#define TCL_RETURN   2
#define TCL_BREAK    3
#define TCL_CONTINUE 4
#define TCL_VOLATILE ((void (*)(char *))1)
#define TCL_STATIC   ((void (*)(char *))0)
#define TCL_DYNAMIC  ((void (*)(char *))3)

void        Tcl_SetResult(Tcl_Interp *irp, char *result, void (*freeProc)(char *));
void        Tcl_AppendResult(Tcl_Interp *irp, ...);
void        Tcl_AppendElement(Tcl_Interp *irp, const char *element);
const char *Tcl_GetStringResult(Tcl_Interp *irp);
void        Tcl_ResetResult(Tcl_Interp *irp);
int         Tcl_Eval(Tcl_Interp *irp, const char *script);
const char *Tcl_SetVar(Tcl_Interp *irp, const char *varName, const char *newValue, int flags);
const char *Tcl_GetVar(Tcl_Interp *irp, const char *varName, int flags);

/* =========================================================================
 * Forward Struct Declarations & Common ABI Structs
 * ========================================================================= */
struct userrec;
struct chanset_t;
struct user_entry;
struct user_entry_type;
struct xtra_key;
struct chanuserrec;
struct list_type;
struct chat_info;
struct file_info;
struct edit_info;
struct xfer_info;
struct bot_info;
struct relay_info;
struct script_info;
struct dns_info;
struct dupwait_info;

typedef struct {
  int family;
  socklen_t addrlen;
  union {
    struct sockaddr sa;
    struct sockaddr_in s4;
    struct sockaddr_in6 s6;
  } addr;
} sockname_t;

typedef struct {
  char *ptr;
  size_t len;
  size_t cap;
} op_strbuf_t;

typedef struct {
  uint32_t dummy[24];
} MD5_CTX;

typedef struct {
  char *name;
  char *flags;
  IntFunc func;
  char *funcname;
} cmd_t;

typedef struct {
  char *name;
  IntFunc func;
} botcmd_t;

typedef struct {
  char *name;
  char *flags;
  IntFunc func;
} botscmd_t;

typedef struct _tcl_strings {
  char *name;
  char *buf;
  int length;
  int flags;
} tcl_strings;

typedef struct _tcl_int {
  char *name;
  int *val;
  int readonly;
} tcl_ints;

typedef struct _tcl_coups {
  char *name;
  int *lptr;
  int *rptr;
} tcl_coups;

typedef struct _tcl_cmds {
  char *name;
  IntFunc func;
} tcl_cmds;

typedef struct _cd_tcl_cmd {
  const char *name;
  IntFunc callback;
  void *cdata;
} cd_tcl_cmd;

struct flag_record {
  int match;
  int global;
  int udef_global;
  intptr_t bot;
  int chan;
  int udef_chan;
};

struct dcc_table {
  char *name;
  int flags;
  void (*eof)(int);
  void (*activity)(int, char *, int);
  int *timeout_val;
  void (*timeout)(int);
  void (*display)(int, op_strbuf_t *);
  int (*expmem)(void *);
  void (*kill)(int, void *);
  void (*output)(int, char *, void *);
  void (*outdone)(int);
};

/* Exact x86_64/LP64 binary layout parity with Eggdrop's struct dcc_t (472 bytes). */
struct dcc_t {
  long sock;
  IP addr;
  sockname_t sockname;
  unsigned int port;
  int ssl;
  struct userrec *user;
  char nick[NICKLEN];
  char host[UHOSTLEN];
  struct dcc_table *type;
  time_t timeval;
  uint64_t status;
  _Atomic int in_flight;
  _Atomic bool close_req;
  _Atomic bool eof_pending;
  _Atomic bool timeout_pending;
  _Atomic uint32_t generation;
  union {
    struct chat_info *chat;
    struct file_info *file;
    struct edit_info *edit;
    struct xfer_info *xfer;
    struct bot_info *bot;
    struct relay_info *relay;
    struct script_info *script;
    struct dns_info *dns;
    struct dupwait_info *dupwait;
    int ident_sock;
    int webui_listen_idx;
    void *other;
  } u;
};

#if defined(__LP64__)
_Static_assert(sizeof(struct dcc_t) == 472, "struct dcc_t ABI size mismatch");
_Static_assert(offsetof(struct dcc_t, nick) == 64, "dcc_t.nick ABI offset mismatch");
_Static_assert(offsetof(struct dcc_t, host) == 97, "dcc_t.host ABI offset mismatch");
#endif

typedef struct tcl_bind_list {
  void *opaque;
} tcl_bind_list_t, *p_tcl_bind_list;

typedef struct _module_entry {
  char *name;
  int major;
  int minor;
  int patch;
  void *hand;
  Function *funcs;
} module_entry;

typedef struct tand_t_rec {
  char bot[HANDLEN + 1];
  struct tand_t_rec *via;
  struct tand_t_rec *next;
  char *ver;
  int share;
  int build;
} tand_t;

typedef struct party_t_rec {
  int sock;
  int chan;
  char nick[NICKLEN];
  char bot[HANDLEN + 1];
  char *from;
  char *away;
  int flag;
  time_t timer;
} party_t;

typedef struct member_t_rec {
  char nick[NICKLEN];
  char uhost[UHOSTLEN];
  struct userrec *user;
  struct member_t_rec *next;
} memberlist;

typedef struct maskrec_t_rec {
  struct maskrec_t_rec *next;
  char *mask;
  char *desc;
  char *user;
  time_t expire;
  time_t added;
  time_t lastactive;
  int flags;
} maskrec;

/* =========================================================================
 * Versioned Eggdrop API Struct
 * ========================================================================= */
#define EGG_API_VERSION 1
#define EGG_API_SLOT    335

typedef struct eggdrop_api {
  uint32_t  version;
  uint32_t  count;
  Function *funcs;
} eggdrop_api_t;

/* =========================================================================
 * Hooks, MODCALLs, Log Levels, Flags, Bind Match Flags
 * ========================================================================= */
#define HOOK_READ_USERFILE             3
#define HOOK_REHASH                    4
#define HOOK_MINUTELY                  5
#define HOOK_DAILY                     6
#define HOOK_HOURLY                    7
#define HOOK_USERFILE                  8
#define HOOK_SECONDLY                  9
#define HOOK_PRE_REHASH                10
#define HOOK_IDLE                      11
#define HOOK_5MINUTELY                 12
#define HOOK_LOADED                    13
#define HOOK_BACKUP                    14
#define HOOK_DIE                       15
#define HOOK_PRE_SELECT                16
#define HOOK_POST_SELECT               17
#define REAL_HOOKS                     18
#define HOOK_SHAREOUT                  105
#define HOOK_SHAREIN                   106
#define HOOK_ENCRYPT_PASS              107
#define HOOK_QSERV                     108
#define HOOK_ADD_MODE                  109
#define HOOK_MATCH_NOTEREJ             110
#define HOOK_RFC_CASECMP               111
#define HOOK_DNS_HOSTBYIP              112
#define HOOK_DNS_IPBYHOST              113
#define HOOK_ENCRYPT_STRING            114
#define HOOK_DECRYPT_STRING            115
#define HOOK_ENCRYPT_PASS2             116
#define HOOK_VERIFY_PASS2              117
#define HOOK_DCC_TELNET_HOSTRESOLVED   118
#define HOOK_WEBUI_FRAME               119
#define HOOK_WEBUI_UNFRAME             120
#define HOOK_LOG                       121

#define MODCALL_START   0
#define MODCALL_CLOSE   1
#define MODCALL_EXPMEM  2
#define MODCALL_REPORT  3

#define FR_GLOBAL 0x00000001
#define FR_BOT    0x00000002
#define FR_CHAN   0x00000004
#define FR_OR     0x40000000
#define FR_AND    0x20000000
#define FR_ANYWH  0x10000000
#define FR_ALL    0x0fffffff

#define USER_AUTOOP        0x00000001
#define USER_BOT           0x00000002
#define USER_COMMON        0x00000004
#define USER_DEOP          0x00000008
#define USER_EXEMPT        0x00000010
#define USER_FRIEND        0x00000020
#define USER_GVOICE        0x00000040
#define USER_HIGHLITE      0x00000080
#define USER_JANITOR       0x00000200
#define USER_KICK          0x00000400
#define USER_HALFOP        0x00000800
#define USER_MASTER        0x00001000
#define USER_OWNER         0x00002000
#define USER_OP            0x00004000
#define USER_PARTY         0x00008000
#define USER_QUIET         0x00010000
#define USER_DEHALFOP      0x00020000
#define USER_BOTMAST       0x00080000
#define USER_UNSHARED      0x00100000
#define USER_VOICE         0x00200000
#define USER_WASOPTEST     0x00400000
#define USER_XFER          0x00800000
#define USER_AUTOHALFOP    0x01000000
#define USER_WASHALFOPTEST 0x02000000
#define USER_DEFAULT       0x40000000

#define BOT_ALT        0x00000001
#define BOT_SHBAN      0x00000002
#define BOT_SHCHAN     0x00000004
#define BOT_SHLIMITED  0x00000008
#define BOT_SHEXEMPT   0x00000010
#define BOT_GLOBAL     0x00000040
#define BOT_HUB        0x00000080
#define BOT_ISOLATE    0x00000100
#define BOT_SHINV      0x00000200
#define BOT_LEAF       0x00000800
#define BOT_SHIGN      0x00002000
#define BOT_PASSIVE    0x00008000
#define BOT_REJECT     0x00020000
#define BOT_AGGRESSIVE 0x00040000
#define BOT_SHUSER     0x00100000

#define MATCH_PARTIAL 0
#define MATCH_EXACT   1
#define MATCH_MASK    2
#define MATCH_CASE    3
#define MATCH_MODE    4
#define MATCH_CRON    5

#define BIND_USE_ATTR     0x010
#define BIND_STACKABLE    0x020
#define BIND_HAS_BUILTINS 0x040
#define BIND_WANTRET      0x080
#define BIND_ALTER_ARGS   0x100
#define BIND_STACKRET     0x200

#define BIND_NOMATCH   0
#define BIND_AMBIGUOUS 1
#define BIND_MATCHED   2
#define BIND_EXECUTED  3
#define BIND_EXEC_LOG  4
#define BIND_QUIT      5

#define LOG_MSGS      0x000001
#define LOG_PUBLIC    0x000002
#define LOG_JOIN      0x000004
#define LOG_MODES     0x000008
#define LOG_CMDS      0x000010
#define LOG_MISC      0x000020
#define LOG_BOTS      0x000040
#define LOG_RAW       0x000080
#define LOG_FILES     0x000100
#define LOG_LEV1      0x000200
#define LOG_LEV2      0x000400
#define LOG_LEV3      0x000800
#define LOG_LEV4      0x001000
#define LOG_LEV5      0x002000
#define LOG_LEV6      0x004000
#define LOG_LEV7      0x008000
#define LOG_LEV8      0x010000
#define LOG_SERV      0x020000
#define LOG_DEBUG     0x040000
#define LOG_WALL      0x080000
#define LOG_SRVOUT    0x100000
#define LOG_BOTNETIN  0x200000
#define LOG_BOTSHRIN  0x400000
#define LOG_BOTNETOUT 0x800000
#define LOG_BOTSHROUT 0x1000000
#define LOG_BOTMSG    0x2000000
#define LOG_ALL       0x3ffffff

#define DP_STDOUT      0x7FF1
#define DP_LOG         0x7FF2
#define DP_SERVER      0x7FF3
#define DP_HELP        0x7FF4
#define DP_STDERR      0x7FF5
#define DP_MODE        0x7FF6
#define DP_MODE_NEXT   0x7FF7
#define DP_SERVER_NEXT 0x7FF8
#define DP_HELP_NEXT   0x7FF9

#define CMD_LEAVE ((Function)(-1))

/* =========================================================================
 * Allocation Helpers Routed Through Zigdrop global[] Table
 * ========================================================================= */
#define nmalloc(x)    ((void *(*)(int, const char *, const char *, int))global[0])((int)(x), MODULE_NAME, __FILE__, __LINE__)
#define nfree(x)      ((void (*)(void *, const char *, const char *, int))global[1])((x), MODULE_NAME, __FILE__, __LINE__)
#define nrealloc(p,x) ((void *(*)(void *, int, const char *, int))global[230])((p), (int)(x), __FILE__, __LINE__)
#define nstrdup(s)    ((char *(*)(const char *, const char *, const char *, int))global[329])((s), MODULE_NAME, __FILE__, __LINE__)

#define op_malloc(x)    nmalloc(x)
#define op_free(x)      nfree(x)
#define op_realloc(p,x) nrealloc((p), (x))
#define op_strdup(s)    nstrdup(s)
static inline void *zig_op_calloc_impl(void *(*alloc_fn)(int, const char *, const char *, int),
                                       size_t nmemb, size_t sz, const char *mod, const char *file, int line) {
  size_t total = nmemb * sz;
  void *p = alloc_fn ? alloc_fn((int)total, mod, file, line) : NULL;
  if (p && total > 0) memset(p, 0, total);
  return p;
}
#define op_calloc(n, s) zig_op_calloc_impl((void *(*)(int, const char *, const char *, int))global[0], (n), (s), MODULE_NAME, __FILE__, __LINE__)

#define user_malloc(x)    op_malloc(x)
#define user_realloc(x,y) op_realloc((x), (y))

static inline int egg_atoi(const char *s) { return (int)strtol(s, NULL, 10); }

/* =========================================================================
 * `Function *global` Dispatch Macros (1:1 parity with src/mod/module.h)
 * ========================================================================= */
typedef void (*putlogfunc)(int, const char *, const char *, ...) ATTRIBUTE_FORMAT(printf, 3, 4);
typedef void (*dprintffunc)(int, const char *, ...) ATTRIBUTE_FORMAT(printf, 2, 3);
typedef void (*chatoutfunc)(const char *, ...) ATTRIBUTE_FORMAT(printf, 1, 2);
typedef void (*chanout_butfunc)(int, int, const char *, ...) ATTRIBUTE_FORMAT(printf, 3, 4);
typedef void (*shareoutfunc)(void *, const char *, ...) ATTRIBUTE_FORMAT(printf, 2, 3);

#define Context do {} while (0)
#define ContextNote(note) do {} while (0)
#define Assert(expr) do {} while (0)

#define debug0(x)                putlog(LOG_DEBUG, "*", (x))
#define debug1(x,a1)             putlog(LOG_DEBUG, "*", (x), (a1))
#define debug2(x,a1,a2)          putlog(LOG_DEBUG, "*", (x), (a1), (a2))
#define debug3(x,a1,a2,a3)       putlog(LOG_DEBUG, "*", (x), (a1), (a2), (a3))
#define debug4(x,a1,a2,a3,a4)    putlog(LOG_DEBUG, "*", (x), (a1), (a2), (a3), (a4))
#define debug5(x,a1,a2,a3,a4,a5) putlog(LOG_DEBUG, "*", (x), (a1), (a2), (a3), (a4), (a5))

/* 3 - 7 */
#define module_rename   ((int (*)(char *, char *))global[3])
#define module_register ((int (*)(const char *, Function *, int, int))global[4])
#define module_find     ((module_entry *(*)(const char *, int, int))global[5])
#define module_depend   ((Function *(*)(const char *, const char *, int, int))global[6])
#define module_undepend ((int (*)(const char *))global[7])

/* 8 - 11 */
#define add_bind_table  ((p_tcl_bind_list (*)(const char *, int, IntFunc))global[8])
#define del_bind_table  ((void (*)(p_tcl_bind_list))global[9])
#define find_bind_table ((p_tcl_bind_list (*)(const char *))global[10])
#define check_tcl_bind  ((int (*)(p_tcl_bind_list, const char *, struct flag_record *, const char *, int))global[11])

/* 12 - 19 */
#define add_builtins     ((int (*)(p_tcl_bind_list, cmd_t *))global[12])
#define rem_builtins     ((int (*)(p_tcl_bind_list, cmd_t *))global[13])
#define add_tcl_commands ((void (*)(tcl_cmds *))global[14])
#define rem_tcl_commands ((void (*)(tcl_cmds *))global[15])
#define add_tcl_ints     ((void (*)(tcl_ints *))global[16])
#define rem_tcl_ints     ((void (*)(tcl_ints *))global[17])
#define add_tcl_strings  ((void (*)(tcl_strings *))global[18])
#define rem_tcl_strings  ((void (*)(tcl_strings *))global[19])

/* 20 - 23 */
#define base64_to_int ((int (*)(const char *))global[20])
#define int_to_base64 ((char *(*)(int))global[21])
#define int_to_base10 ((char *(*)(int))global[22])
#define simple_sprintf ((int (*)(char *, const char *, ...))global[23])

/* 46, 51 - 83 */
#define adduser           ((struct userrec *(*)(struct userrec *, const char *, const char *, const char *, int))global[46])
#define deluser           ((int (*)(const char *))global[51])
#define addhost_by_handle ((void (*)(const char *, const char *))global[52])
#define delhost_by_handle ((int (*)(const char *, const char *))global[53])
#define get_user_by_handle ((struct userrec *(*)(struct userrec *, const char *))global[56])
#define get_user_by_host  ((struct userrec *(*)(const char *))global[57])
#define change_handle     ((int (*)(struct userrec *, const char *))global[60])
#define count_users       ((int (*)(struct userrec *))global[62])
#define break_down_flags  ((void (*)(const char *, struct flag_record *, struct flag_record *))global[64])
#define build_flags       ((void (*)(char *, struct flag_record *, struct flag_record *))global[65])
#define flagrec_eq        ((int (*)(struct flag_record *, struct flag_record *))global[66])
#define flagrec_ok        ((int (*)(struct flag_record *, struct flag_record *))global[67])
#define shareout          (*(shareoutfunc *)(global[68]))
#define dprintf           ((dprintffunc)(global[69]))
#define chatout           ((chatoutfunc)(global[70]))
#define chanout_but       ((chanout_butfunc)(global[71]))
#define get_user_flagrec  ((void (*)(struct userrec *, struct flag_record *, const char *))global[74])
#define set_user_flagrec  ((void (*)(struct userrec *, struct flag_record *, const char *))global[75])

/* 88 - 139 */
#define check_tcl_event  ((void (*)(const char *))global[88])
#define dcc              (*(struct dcc_t **)global[92])
#define chanset          (*(struct chanset_t **)(global[93]))
#define userlist         (*(struct userrec **)(global[94]))
#define max_dcc          (*(int *)global[100])
#define dcc_total        (*(int *)global[111])
#define origbotname      ((char *)(global[115]))
#define botuser          ((char *)(global[116]))
#define admin            ((char *)(global[117]))
#define userfile         ((char *)(global[118]))
#define ver              ((char *)(global[119]))
#define Version          ((char *)(global[122]))
#define botnetnick       ((char *)(global[123]))
#define now              (*(time_t *)global[129])
#define tputs            ((void (*)(int, const char *, unsigned int))global[125])
#define killsock         ((void (*)(int))global[126])
#define newsplit         ((char *(*)(char **))global[137])
#define splitnick        ((char *(*)(char **))global[138])
#define splitc           ((void (*)(char *, char *, char))global[139])
#define open_telnet      ((int (*)(int, const char *, int))global[140])
#define timer_create_secs ((int (*)(int, const char *, IntFunc))global[141])
#define timer_destroy    ((int (*)(int, const char *, IntFunc))global[142])
#define iptostr          ((const char *(*)(IP))global[143])
#define my_htonl         ((IP (*)(IP))global[144])

/* 153 - 224 */
#define wild_match       ((int (*)(const char *, const char *))global[153])
#define maskaddr         ((void (*)(const char *, char *, int))global[154])
#define maskhost(a,b)    maskaddr((a), (b), 3)
#define maskban(a,b)     maskaddr((a), (b), 3)
#define rmspace          ((void (*)(char *))global[162])
#define add_hook(a,b)    (((void (*)(int, Function))global[172])((a), (Function)(b)))
#define del_hook(a,b)    (((void (*)(int, Function))global[173])((a), (Function)(b)))
#define H_dcc            (*(p_tcl_bind_list *)(global[174]))
#define H_filt           (*(p_tcl_bind_list *)(global[175]))
#define H_chon           (*(p_tcl_bind_list *)(global[176]))
#define H_chof           (*(p_tcl_bind_list *)(global[177]))
#define H_load           (*(p_tcl_bind_list *)(global[178]))
#define H_unld           (*(p_tcl_bind_list *)(global[179]))
#define H_chat           (*(p_tcl_bind_list *)(global[180]))
#define H_act            (*(p_tcl_bind_list *)(global[181]))
#define H_bcst           (*(p_tcl_bind_list *)(global[182]))
#define H_bot            (*(p_tcl_bind_list *)(global[183]))
#define H_link           (*(p_tcl_bind_list *)(global[184]))
#define H_disc           (*(p_tcl_bind_list *)(global[185]))
#define H_away           (*(p_tcl_bind_list *)(global[186]))
#define H_nkch           (*(p_tcl_bind_list *)(global[187]))
#define u_addban         ((int (*)(struct chanset_t *, const char *, const char *, const char *, time_t, int))global[189])
#define u_delban         ((int (*)(struct chanset_t *, const char *, int))global[190])
#define ischanban        ((int (*)(struct chanset_t *, const char *))global[191])
#define putlog           ((putlogfunc)(global[197]))
#define findchan         ((struct chanset_t *(*)(const char *))global[205])
#define findchan_by_dname ((struct chanset_t *(*)(const char *))global[206])
#define botname          ((char *)(global[211]))
#define rfc_casecmp      ((int (*)(const char *, const char *))(*(Function **)(global[218])))
#define rfc_ncasecmp     ((int (*)(const char *, const char *, int *))(*(Function **)(global[219])))
#define H_event          (*(p_tcl_bind_list *)(global[224]))

/* 335 - 341 */
#define egg_api          ((eggdrop_api_t *)(global[EGG_API_SLOT]))
#define notcl_setvar     ((void (*)(const char *, const char *))global[338])
#define notcl_getvar     ((const char *(*)(const char *, char *, size_t))global[339])
#define egg_eval         ((int (*)(const char *))global[340])
#define egg_eval_log     ((int (*)(const char *, const char *))global[341])

static inline const char *egg_check_api(Function *g, unsigned int need_count) {
  eggdrop_api_t *api = (eggdrop_api_t *)(g[EGG_API_SLOT]);
  if (!api || api->version < EGG_API_VERSION)
    return "This module requires a newer zigdrop (API version mismatch).";
  if (api->count < need_count)
    return "This module requires a newer zigdrop (missing API entries).";
  return NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* _ZIGDROP_COMPAT_H */
