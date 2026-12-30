# Removed, not updated: dpkg says "remove", rpm 0 (packages left).
if { [ "$1" = remove ] || [ "$1" = 0 ]; } && aa-enabled --quiet 2>/dev/null; then
  for p in gallium-launcher gallium gallium-signer gallium-bluetooth; do
    apparmor_parser -R "/etc/apparmor.d/$p" >/dev/null 2>&1 || true
  done
fi
