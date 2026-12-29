# Runs the simulator, a new device each time: run.sh --mk5|--q1 [ARG...].
# Its USB is /sock/ckcc-simulator.sock (datagrams, one per HID report), its
# memory card and its other files are /sock/work.
cd /fw/unix
/bin/rm -rf /sock/work /sock/ckcc-simulator.sock
cp -r work /sock/work
mkdir -p /sock/work/MicroSD /sock/work/settings /sock/work/VirtDisk /sock/work/debug
# Its screen and its lights go nowhere, it has no keys (-1).
cd /sock/work
export MICROPYPATH=:/fw/shared
exec 3<>/dev/null
exec /fw/unix/coldcard-mpy -X heapsize=9m -i /fw/unix/sim_boot.py 3 -1 3 3 \
  "$@" /sock/ckcc-simulator.sock </dev/null
