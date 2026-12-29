/* Keycard Shell for make shell-sim: the firmware's own code (menus, scan,
 * accounts, transactions, messages, multisigs) with this file as its
 * user, camera, screen and card.
 *
 * It talks in lines over stdin and stdout. In: `do A > B > C`, menu
 * entries by the names on screen. Then, until `end`, out:
 *   scan                 the camera is on: send `code TEXT` until `read`
 *   more, refused, read  what became of a code
 *   card export T PATH   the card must answer: `apdu HEX`
 *   card sign A PATH HASH
 *   show TEXT            one code of its screen
 *   output SATS OWN SCRIPT, message HEX, page HEX, info TEXT, found N
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bitcoin/bitcoin.h"
#include "core/core.h"
#include "core/core_multisig.h"
#include "core/settings.h"
#include "hal_host.h"
#include "keycard/keycard_cmdset.h"
#include "mem.h"
#include "qrcode/qrcode.h"
#include "qrcode/qrscan.h"
#include "ui/i18n.h"
#include "ui/menu.h"
#include "ui/ui_internal.h"
#include "ui_host.h"
#include "ur/ur.h"

/* As in qrcode/qrout.c, which needs the real screen. */
#define SEGMENT 200
/* Addresses searched on each of the two chains: the device goes on to
 * UI_VERIFY_MAX_INDEX, slowly here. */
#define SEARCHED 20

static char line[1 << 16];

static void fail(const char *what) {
  printf("broken %s\n", what);
  exit(1);
}

static char *next(void) {
  fflush(stdout);
  if (!fgets(line, sizeof line, stdin)) exit(0);
  line[strcspn(line, "\n")] = 0;
  return line;
}

static void hex(const uint8_t *d, size_t len) {
  for (size_t i = 0; i < len; i++) printf("%02x", d[i]);
}

/* ---- the menus */

static char *rest; /* entries still to choose, "A > B" */

static i18n_str_id_t choose(const menu_t *menu) {
  while (rest) {
    char *name = rest, *sep = strstr(rest, " > ");
    if (sep) *sep = 0;
    rest = sep ? sep + 3 : NULL;
    int i = 0;
    while (i < menu->len && strcmp(LSTR(menu->entries[i].label_id), name)) i++;
    if (i == menu->len) fail(name);
    if (!menu->entries[i].submenu) return menu->entries[i].label_id;
    menu = menu->entries[i].submenu;
  }
  fail("menu not finished");
  return 0;
}

core_evt_t __wrap_ui_menu(const char *title, const menu_t *menu, i18n_str_id_t *selected,
                          i18n_str_id_t marked, uint8_t usb, ui_menu_opt_t opts, uint8_t page,
                          uint8_t last) {
  if (rest) {
    *selected = choose(menu);
    return CORE_EVT_UI_OK;
  }
  if (menu == &menu_connect) return CORE_EVT_UI_CANCELLED;
  /* The list of multisigs: the last one taken in. */
  *selected = menu->entries[menu->len - 1].label_id;
  return CORE_EVT_UI_OK;
}

/* ---- the screen */

core_evt_t __wrap_ui_info(info_icon_t icon, const char *msg, const char *sub, ui_info_opt_t opts) {
  printf("info %s\n", msg);
  return CORE_EVT_UI_OK;
}

core_evt_t __wrap_ui_prompt(const char *title, const char *msg, ui_info_opt_t opts) {
  return CORE_EVT_UI_OK;
}

core_evt_t __wrap_ui_read_number(const char *title, uint32_t min, uint32_t max, uint32_t *num,
                                 bool show_max) {
  *num = 0;
  return CORE_EVT_UI_OK;
}

void __wrap_ui_card_transport_error(void) { printf("info card error\n"); }

core_evt_t __wrap_ui_display_btc_tx(const btc_tx_ctx_t *tx) {
  for (size_t i = 0; i < tx->output_count; i++) {
    uint64_t sats;
    memcpy(&sats, tx->outputs[i].amount, sizeof sats);
    printf("output %llu %d ", (unsigned long long)sats, tx->output_data[i].change);
    hex(tx->outputs[i].script, tx->outputs[i].script_len);
    printf("\n");
  }
  return CORE_EVT_UI_OK;
}

core_evt_t __wrap_ui_display_msg(addr_type_t t, const uint8_t *addr, const uint8_t *msg,
                                 uint32_t len) {
  printf("message ");
  hex(msg, len);
  printf("\n");
  return CORE_EVT_UI_OK;
}

core_evt_t ui_display_paged_text(const char *title, const char *text, uint32_t len) {
  printf("page ");
  hex((const uint8_t *)text, len);
  printf("\n");
  return CORE_EVT_UI_OK;
}

/* qrout_display_ur: one still code, or parts without end (here three
 * times as many as the plain ones). */
core_evt_t __wrap_ui_display_ur_qr(const char *title, const uint8_t *data, uint32_t len,
                                   ur_type_t type) {
  static ur_out_t ur;
  static char text[4096];
  ur_out_init(&ur, type, data, len, SEGMENT);
  uint32_t n = ur.part.ur_part_seqLen;
  for (uint32_t i = 0; i < (n > 1 ? 3 * n : 1); i++) {
    app_err_t e = n > 1 ? ur_encode_next(&ur, text, sizeof text) : ur_encode(&ur, text, sizeof text);
    if (e != ERR_OK) fail("screen code");
    printf("show %s\n", text);
  }
  return CORE_EVT_UI_OK;
}

/* ui/address.c, ui_verify_address_search. */
core_evt_t __wrap_ui_verify_address(ui_verify_match_fn_t match, void *ctx, uint32_t first,
                                    uint32_t last, bool *found) {
  *found = false;
  if (last - first >= SEARCHED) last = first + SEARCHED - 1;
  for (uint32_t change = 0; change < 2 && !*found; change++)
    for (uint32_t i = first; i <= last && !*found; i++)
      if (match(ctx, change, i, found) != ERR_OK) fail("address search");
  printf("found %d\n", *found);
  return CORE_EVT_UI_OK;
}

/* ---- the camera: qrscan.c reads a code whose text we have already */

static const char *seen;

int quirc_count(const struct quirc *q) { return 1; }
void quirc_extract(const struct quirc *q, int index, struct quirc_code *code) {}
quirc_decode_error_t quirc_decode(const struct quirc_code *code, struct quirc_data *data) {
  size_t len = strlen(seen);
  if (len >= sizeof data->payload) return QUIRC_ERROR_DATA_OVERFLOW;
  memset(data, 0, sizeof *data);
  memcpy(data->payload, seen, len);
  data->payload_len = len;
  data->data_type = QUIRC_DATA_TYPE_BYTE;
  return QUIRC_SUCCESS;
}

extern app_err_t qrscan_decode(struct quirc *qrctx, ur_t *ur);
extern app_err_t qrscan_deserialize(ur_t *ur);

/* qrscan_scan, without its picture and light. */
core_evt_t __wrap_ui_qrscan(ur_type_t type, void *out) {
  static struct quirc q;
  static ur_t ur;
  memset(&ur, 0, sizeof ur);
  ur.data_max_len = MEM_HEAP_SIZE;
  ur.buffer = g_mem_heap;
  g_ui_cmd.params.qrscan.out = out;
  g_ui_cmd.params.qrscan.type = type;
  printf("scan\n");
  for (;;) {
    char *l = next();
    if (strncmp(l, "code ", 5)) return CORE_EVT_UI_CANCELLED;
    seen = l + 5;
    app_err_t e = qrscan_decode(&q, &ur);
    if (e == ERR_QRNOUR || (e == ERR_OK && qrscan_deserialize(&ur) == ERR_OK)) {
      printf("read\n");
      return CORE_EVT_UI_OK;
    }
    if (e == ERR_OK) ur.crc = ur.percent_done = 0;
    printf(e == ERR_NEED_MORE_DATA ? "more\n" : "refused %d\n", e);
  }
}

core_evt_t __wrap_ui_qrscan_tx(ur_type_t *type, void *out) {
  core_evt_t e = __wrap_ui_qrscan(UR_ANY_TX, out);
  *type = g_ui_cmd.params.qrscan.type;
  return e;
}

core_evt_t ui_qrscan_multisig(ur_type_t *type, void *out) {
  core_evt_t e = __wrap_ui_qrscan(UR_ANY_MULTISIG, out);
  *type = g_ui_cmd.params.qrscan.type;
  return e;
}

/* ---- the card: its answers come from the other side, whole APDUs */

static app_err_t card(keycard_t *kc) {
  char *l = next();
  if (strncmp(l, "apdu ", 5)) fail("card answer");
  size_t n = 0;
  unsigned b;
  for (l += 5; sscanf(l, "%2x", &b) == 1 && n < APDU_BUF_LEN; l += 2) kc->apdu.data[n++] = b;
  kc->apdu.lr = n;
  return ERR_OK;
}

app_err_t __wrap_keycard_cmd_export_key(keycard_t *kc, uint8_t type, uint8_t *path, uint8_t len) {
  printf("card export %d ", type);
  hex(path, len);
  printf(".\n");
  return card(kc);
}

app_err_t __wrap_keycard_cmd_sign(keycard_t *kc, keycard_sign_algo_t algo, uint8_t *path,
                                  uint8_t len, uint8_t *hash) {
  printf("card sign %d ", algo);
  hex(path, len);
  printf(". ");
  hex(hash, algo == KEYCARD_SIGN_BIP340_SCHNORR ? 64 : 32);
  printf("\n");
  return card(kc);
}

/* core/core_task.c, core_action_run, for what Gallium asks for. */
static void act(i18n_str_id_t id) {
  switch (id) {
  case MENU_QRCODE: core_qr_run(); break;
  case MENU_CONNECT: core_connect_wallet(); break;
  case MENU_ADDRESS_VERIFY: core_addresses_verify(); break;
  case MENU_MULTISIG_IMPORT: core_multisig_import(); break;
  case MENU_MULTISIG_VERIFY: core_multisig_verify(); break;
  default: fail("no such action");
  }
}

int main(void) {
  hal_host_flash_reset();
  hal_host_aes_reset();
  hal_host_derive_reset();
  hal_host_rng_seed(1);
  host_ui_reset();
  for (;;) {
    char *l = next();
    if (strncmp(l, "do ", 3)) fail("command");
    static char menu[256];
    snprintf(menu, sizeof menu, "%s", l + 3);
    rest = menu;
    act(choose(&menu_mainmenu));
    if (rest) fail("more menu than the device has");
    printf("end\n");
  }
}
