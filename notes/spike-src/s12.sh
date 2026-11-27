set -u
mount -t binfmt_misc none $S/bm
magic=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
printf ':pnpmtest:M:0:%s::%s:\n' "$magic" "$S/spike/h" > $S/bm/register || echo REGISTER FAILED
cat $S/bm/pnpmtest
export SPIKE_MODE=report
for c in "pnpm --version" "/usr/bin/pnpm --version" "pn --version" "pnpx --version" "$S/spike/pnpm-copy --version" "$S/spike/othername --version" "/usr/bin/true"; do
  printf '%-40s -> ' "$c"; out=$($c 2>&1); echo "rc=$? $out" | head -c 300; echo
done
