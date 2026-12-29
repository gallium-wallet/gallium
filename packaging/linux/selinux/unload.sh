# Removed, not updated: dpkg says "remove", rpm 0 (packages left).
if { [ "$1" = remove ] || [ "$1" = 0 ]; } && t=$(gallium_store); then
  if semodule -n -s "$t" -X 200 -r gallium >/dev/null 2>&1 && selinuxenabled; then
    load_policy && gallium_labels
  fi
fi
true
