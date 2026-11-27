set -u
cd $S/proj
SB=${SANDBOX:?set SANDBOX to a bwrap wrapper script}
export H2_SANDBOX=$SB
mount -t binfmt_misc none $S/bm
reg() { m=$(head -c 64 "$1" | xxd -p -c 64 | sed 's/../\\x&/g'); printf ':%s:M:0:%s::%s:T\n' "$2" "$m" "$S/spike/h2" > $S/bm/register; }
reg /usr/bin/pnpm p; reg $S/spike/tiny tiny
hf() { hyperfine -N -w 10 -r "$1" --style basic "$2" 2>&1 | rg 'Wall'; }
echo "tiny via handler (userns+mount, no bwrap):"; H2_MODE=direct hf 300 $S/spike/tiny
echo "tiny via handler + sandbox script (bash+git+bwrap):"; H2_MODE= hf 100 $S/spike/tiny
echo "pnpm --version via handler, no bwrap:"; H2_MODE=direct hf 40 '/usr/bin/pnpm --version'
echo "pnpm --version via handler + sandbox:"; H2_MODE= hf 40 '/usr/bin/pnpm --version'
echo -1 > $S/bm/tiny; echo -1 > $S/bm/p
echo "tiny plain:"; hf 300 $S/spike/tiny
echo "bwrap alone (minimal):"; hf 100 'bwrap --ro-bind /usr /usr --symlink usr/lib64 /lib64 --unshare-all /usr/bin/true'
echo "pnpm plain:"; hf 40 '/usr/bin/pnpm --version'
