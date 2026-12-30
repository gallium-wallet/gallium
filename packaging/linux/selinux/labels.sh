# The SELinux types of the programs and of each user's Gallium folder, as the
# policy now in force has them.
gallium_labels() {
  restorecon /usr/bin/gallium-launcher /usr/bin/gallium /usr/bin/gallium-signer /usr/bin/gallium-bluetooth 2>/dev/null || true
  getent passwd | cut -d: -f6 | sort -u | while read -r h; do
    if [ -d "$h/.config/Gallium" ]; then restorecon -R "$h/.config/Gallium" || true; fi
  done
}
# The policy this system uses, if it has the tools to add to it.
gallium_store() {
  command -v semodule >/dev/null 2>&1 && [ -r /etc/selinux/config ] || return 1
  t=$(sed -n 's/^SELINUXTYPE=\([A-Za-z0-9_-]*\).*/\1/p' /etc/selinux/config)
  [ -n "$t" ] && [ -d "/etc/selinux/$t/policy" ] && echo "$t"
}
