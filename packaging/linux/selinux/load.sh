# The SELinux policy, where the system has SELinux; without it, or if it does
# not load, Gallium runs as it does without a policy. Added even if SELinux
# is off now (image builds, a system booted without it).
if t=$(gallium_store); then
  if semodule -n -s "$t" -X 200 -i /usr/share/selinux/packages/gallium.cil; then
    if selinuxenabled; then load_policy && gallium_labels; fi
  else
    echo "gallium-wallet: the SELinux policy was not loaded"
  fi
fi
