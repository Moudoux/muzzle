set -u
mount -t binfmt_misc none $S/bm
m=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
# "container": own userns + mount ns + root that has /usr (so pnpm) but not the handler path
ctr() { bwrap --unshare-user --unshare-pid --ro-bind /usr /usr --symlink usr/lib /lib64 --proc /proc --dev /dev --tmpfs /tmp /usr/bin/pnpm --version 2>&1 | tail -2; echo "rc=$?"; }
printf ':p:M:0:%s::%s:T\n' "$m" "$S/spike/h" > $S/bm/register
echo "--- T, no F, handler not visible in container:"; SPIKE_MODE=report ctr
echo -1 > $S/bm/p
printf ':p:M:0:%s::%s:TF\n' "$m" "$S/spike/h" > $S/bm/register
echo "--- TF, handler not visible in container:"; SPIKE_MODE=report ctr
