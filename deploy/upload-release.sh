#!/usr/bin/env bash
# Upload one immutable release artifact over a slow VPN. Repeat after interruption.
# OCULA_SSH_SOCKET=/path/to/socket bash deploy/upload-release.sh web.tgz user@host /opt/app/releases/VERSION/web.tgz
set -euo pipefail
umask 077
export LC_ALL=C
[[ $# == 3 ]] || { echo '用法：upload-release.sh 本地文件 用户@服务器 远端绝对文件路径' >&2; exit 2; }
file=$1
host=$2
dest=$3
[[ -f "$file" && -s "$file" ]] || { echo '本地文件为空或不存在' >&2; exit 2; }
# SSH passes the remote command through a shell. Accept simple release paths only.
[[ "$host" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_@.-]*$ && "$dest" =~ ^(/[a-zA-Z0-9_.-]+)+$ &&
   ! "$dest/" =~ /\.\.?/ ]] || { echo '请检查目标主机和路径' >&2; exit 2; }
options=(-o BatchMode=yes -o ConnectTimeout=12 -o ServerAliveInterval=20 -o ServerAliveCountMax=5)
if [[ -n ${OCULA_SSH_SOCKET:-} ]]; then options+=(-o "ControlPath=$OCULA_SSH_SOCKET"); fi
remote(){ ssh "${options[@]}" "$host" "$@"; }
digest(){ shasum -a 256 < "$1" | cut -d' ' -f1; }
hash=$(digest "$file")
dir="$dest.parts-$hash"
state=$(remote "set -e; umask 077; if test -e '$dest'; then
  echo '$hash  $dest' | sha256sum -c - >/dev/null || { echo '远端已有不同文件，请使用新的发布目录' >&2; exit 1; }
  echo complete
else
  mkdir -p '$dir'; cd '$dir'
  if test -n \"\$(find . -maxdepth 1 -name 'chunk-????' -print -quit)\"; then sha256sum chunk-????; fi
fi")
if [[ "$state" == complete ]]; then echo '文件已校验，无需上传'; exit 0; fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ocula-parts.XXXXXXXX")
trap 'for f in "$work"/chunk-????; do if [[ -f "$f" ]]; then unlink "$f"; fi; done; rmdir "$work"' EXIT
split -b 131072 -a 4 < "$file" - "$work/chunk-"
parts=("$work"/chunk-????)
i=0
for part in "${parts[@]}"; do
  name=${part##*/}
  i=$((i+1))
  if grep -Fxq "$(digest "$part")  $name" <<< "$state"; then
    echo "$i/${#parts[@]} 已校验，跳过"
    continue
  fi
  # scp -l uses Kbit/s. Send at most one 128 KiB chunk per invocation.
  scp -q -l 192 "${options[@]}" "$part" "$host:$dir/$name"
  echo "$i/${#parts[@]} 已传输"
done
remote "set -e; umask 077; cd '$dir'; export LC_ALL=C
  cat chunk-???? > assembled
  echo '$hash  assembled' | sha256sum -c -
  ln assembled '$dest'
  unlink assembled
  for f in chunk-????; do unlink \"\$f\"; done
  cd /; rmdir '$dir'"
