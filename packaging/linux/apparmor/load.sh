# The AppArmor profiles, where AppArmor is on; without it, or if they do not
# load, Gallium runs as it does without them.
if aa-enabled --quiet 2>/dev/null; then
  for p in gallium-bluetooth gallium-signer gallium gallium-launcher; do
    apparmor_parser -r -T -W "/etc/apparmor.d/$p" || echo "gallium-wallet: the AppArmor profile $p was not loaded"
  done
fi
