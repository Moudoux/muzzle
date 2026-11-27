set -u
mount -t binfmt_misc none $S/bm
magic=$(head -c 64 /usr/bin/pnpm | xxd -p -c 64 | sed 's/../\\x&/g')
export SPIKE_MODE=report
for fl in "" P O PO T TP TF L; do
  printf ':t:M:0:%s::%s:%s\n' "$magic" "$S/spike/h" "$fl" > $S/bm/register 2>/dev/null || { echo "flags=$fl: REJECTED"; continue; }
  printf 'flags=%-3s ' "$fl"; (cd /usr/bin && ./pn --version 2>&1 | sed "s#$S/spike/##g")
  echo -1 > $S/bm/t
done
