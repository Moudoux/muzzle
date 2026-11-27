mount -t binfmt_misc none $S/bm
m=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
printf ':p:M:0:%s::%s:T\n' "$m" "$S/spike/h" > $S/bm/register
export SPIKE_MODE=report
echo "--- via ld.so:"; /usr/lib/ld-linux-x86-64.so.2 /usr/bin/pnpm --version 2>&1 | cut -c1-30
echo "--- unshare+empty mount (deliberate bypass):"; unshare --user --mount sh -c 'mount -t binfmt_misc none $S/bm 2>&1; pnpm --version' 2>&1 | cut -c1-40
echo "--- comm under T:"; SPIKE_MODE=report sh -c 'exec -a weird /usr/bin/pnpm' 2>&1 | cut -c1-80
