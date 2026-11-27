set -u
mount -t binfmt_misc none $S/bm
magic=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
printf ':pnpmtest:M:0:%s::%s:\n' "$magic" "$S/spike/h" > $S/bm/register
export SPIKE_MODE=report
echo "--- a) child userns, no own mount:"
unshare --user --map-root-user sh -c 'pnpm --version 2>&1 | cut -c1-40'
echo "--- b) child userns + empty binfmt_misc mount:"
unshare --user --map-root-user --mount sh -c 'mount -t binfmt_misc none $S/bm2 && pnpm --version 2>&1 | cut -c1-40'
echo "--- c) plain bwrap in U1:"
bwrap --dev-bind / / --unshare-user pnpm --version 2>&1 | cut -c1-40
echo "--- d) empty mount in child, then bwrap inside it:"
unshare --user --map-root-user --mount sh -c 'mount -t binfmt_misc none $S/bm2 && bwrap --dev-bind / / --unshare-user --unshare-pid pnpm --version 2>&1 | cut -c1-40'
echo "--- e) empty mount then umount, does hiding persist?"
unshare --user --map-root-user --mount sh -c 'mount -t binfmt_misc none $S/bm2 && umount $S/bm2 && pnpm --version 2>&1 | cut -c1-40'
echo "--- f) default handler mode (execv argv[1]) in U1 = loop?"
SPIKE_MODE=exec pnpm --version 2>&1 | cut -c1-60 | tail -3
