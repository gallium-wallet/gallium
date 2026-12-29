# Devices already plugged in get the access rules too.
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload >/dev/null 2>&1 || true
  udevadm trigger --action=change --subsystem-match=usb --subsystem-match=hidraw >/dev/null 2>&1 || true
fi
