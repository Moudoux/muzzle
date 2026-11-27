set -u
mount -t binfmt_misc none $S/bm
magic=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
printf ':t:M:0:%s::%s:T\n' "$magic" "$S/spike/h2" > $S/bm/register
export H2_SANDBOX=${SANDBOX:?set SANDBOX to a bwrap wrapper script}
cd $S/proj
echo "--- version:"; pnpm --version; echo rc=$?
echo "--- init:"; pnpm init >/dev/null; echo rc=$?; ls
jq '.scripts.t = "echo HOME=$HOME; touch $HOME/.spike-escape && echo touched; touch /usr/x 2>&1 | tail -1; ls /tmp | wc -l; cat /proc/self/status | grep -E \"^(Uid|NSpid)\"; pnpm --version"' package.json > p && mv p package.json
echo "--- script (nested pnpm too):"; pnpm run t 2>&1 | tail -6
echo "--- add:"; pnpm add is-number 2>&1 | tail -3; ls node_modules
echo "--- copy:"; $S/spike/pnpm-copy --version; echo rc=$?
echo "--- pnpx:"; pnpx --version 2>&1 | tail -1
