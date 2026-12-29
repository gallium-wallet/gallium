# Builds /shell from the firmware in /fw and shell.c (in the Dockerfile).
# The sources and flags are those of the firmware's tests/CMakeLists.txt.
cd /fw
# The tests' empty menus, for the firmware's own (app/ui/menu.c).
sed -i '/^const menu_t menu_/d' tests/host/ui_host.c
A=app T=tests/host
src="$(ls $A/crypto/*.c | grep -v ecdsa_soft)
$(ls $A/bitcoin/*.c $A/ethereum/*.c $A/iso7816/*.c $A/keycard/*.c \
  $A/storage/*.c $A/ur/*.c zcbor/*.c)
$A/util/tlv.c $A/json/jsmn.c $A/usb/usb.c $A/ui/i18n.c $A/ui/english.c $A/ui/menu.c
$A/core/settings.c $A/core/core.c $A/core/core_btc.c $A/core/core_btc_sig.c
$A/core/core_eth.c $A/core/core_multisig.c $A/core/updater.c $A/qrcode/qrscan.c
$(ls $T/*.c)"
# What shell.c answers instead: the card, the camera, the screen.
wrap=
for f in keycard_cmd_export_key keycard_cmd_sign ui_qrscan ui_qrscan_tx ui_menu ui_info \
  ui_prompt ui_read_number ui_card_transport_error ui_display_btc_tx ui_display_msg \
  ui_display_ur_qr ui_verify_address; do wrap="$wrap -Wl,--wrap=$f"; done
# Code that needs a real screen is never reached: gc-sections drops it.
# Without __ARM_ARCH: its assembly is for 32-bit ARM, and on 64-bit ARM
# it assembles too but clears what it should turn around (rev32).
gcc -U__ARM_ARCH -static -O1 -fno-strict-aliasing -w -std=c11 -ffunction-sections -fdata-sections \
  -DHOST_TEST -DSOFT_SHA256 -DSOFT_CRC32 -DSMARTCARD_CLOCK=200000000 -DZCBOR_CANONICAL \
  -include $A/variant.h -Itests -I$T -I$T/freertos -I$A -I$A/qrcode -Izcbor -Itests/unity \
  /emu/shell.c $src tests/framework/test_util.c tests/unity/unity.c \
  -Wl,--gc-sections $wrap -lm -o /shell
