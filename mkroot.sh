#!/bin/bash
# Builds the guest's file system (an initramfs) from programs already installed on this machine.
# usage: mkroot.sh out.img [extra program ...]
set -euo pipefail
PATH=/usr/bin:/usr/sbin:/bin:/usr/local/bin       # system programs only, not wrappers from your shell
here=$(cd "$(dirname "$0")" && pwd); out=$(realpath -m "$1"); shift
root=$(mktemp -d); chmod 755 "$root"; trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{usr/bin,usr/lib64,usr/lib,proc,sys,dev,tmp,run,etc,var,root,home/user,work}
ln -s usr/bin "$root/bin"; ln -s usr/bin "$root/sbin"; ln -s usr/lib64 "$root/lib64"; ln -s usr/lib "$root/lib"; ln -s bin "$root/usr/sbin"
ln -s ../lib64 "$root/usr/lib/x86_64-linux-gnu"       # where Debian and Ubuntu programs look
libs() { { ldd "$1" 2>/dev/null || true; } | { grep -oE '/[^ ]+\.so[^ ]*' || true; } | while read -r l; do
  [ -e "$root/usr/lib64/${l##*/}" ] || cp -L "$l" "$root/usr/lib64/${l##*/}"; done; }
declare -A have
add() { local p; p=$(type -P "$1") || { echo "mkroot: $1 is not installed" >&2; return 1; }
  [ -e "$root/usr/bin/${p##*/}" ] && return; local id; id=$(stat -Lc %d.%i "$p")       # some systems keep a hundred programs in one file
  if [ -n "${have[$id]:-}" ]; then ln "$root/usr/bin/${have[$id]}" "$root/usr/bin/${p##*/}"; else cp -L "$p" "$root/usr/bin/${p##*/}"; libs "$p"; have[$id]=${p##*/}; fi; }
for b in python3 bash sh ls cat cp mv rm mkdir chmod ln env id uname date sleep echo head tail grep sed awk find sort wc tr cut base64 \
         touch tar gzip ip curl "$@"; do add "$b"; done
# What install scripts expect to find. A script that stops at a missing program looks harmless, so take every one this machine has.
for b in true false test [ seq dirname basename mktemp uniq xargs tee stat readlink realpath install which cmp diff patch du df ps pgrep pkill kill free uptime watch nohup timeout wget whoami hostname \
         tac rev paste expr printf yes nproc od xxd hexdump md5sum sha1sum sha256sum sha512sum base32 cksum getent chown chgrp truncate shuf nl split fold comm join tty stty dd mkfifo sync rmdir unlink \
         unzip zip xz bzip2 zstd perl git make nc ncat socat telnet ssh scp ssh-keygen file strings egrep fgrep zcat gunzip less more vi nano who groups lsof ss mount umount flock setsid script getopt jq \
         numfmt tsort logger printenv pwd sqlite3 gpg dig host; do PATH=/usr/bin:/usr/sbin:/bin add "$b" 2>/dev/null || true; done
for d in $(perl -MConfig -e 'print "$Config{privlibexp} $Config{archlibexp}"' 2>/dev/null || true); do [ ! -d "$d" ] || { mkdir -p "$root$d"; tar -C "$d" -h --exclude=vendor_perl --exclude=pod --exclude='*.pod' --exclude=unicore/lib -cf - . 2>/dev/null | tar -C "$root$d" -xf -; } || true; done
perl -e 'for (qw(Carp Exporter POSIX Socket IO::Socket::INET IO::Socket::IP IO::Select HTTP::Tiny JSON::PP MIME::Base64 Digest::SHA Digest::MD5 File::Temp File::Path File::Copy File::Find Getopt::Long Data::Dumper Encode Time::HiRes
  Time::Local List::Util Storable Cwd Sys::Hostname IPC::Open3 Term::ANSIColor)) { eval "require $_" } print "$_\n" for grep { -f } values %INC, @DynaLoader::dl_shared_objects' 2>/dev/null | while read -r f; do [ -e "$root$f" ] || install -Dm755 "$f" "$root$f"; done || true      # Fedora keeps parts of Perl itself among the add-ons
g=$(git --exec-path 2>/dev/null || true); if [ -x "$g/git-remote-https" ]; then mkdir -p "$root$g"; mkdir -p "$root/usr/share/git-core/templates"; for b in git-remote-http git-remote-https git-http-push; do cp -L "$g/$b" "$root$g/"; done; libs "$g/git-remote-https"; fi
[ ! -d /usr/lib/locale/C.utf8 ] || { mkdir -p "$root/usr/lib/locale"; cp -rL /usr/lib/locale/C.utf8 "$root/usr/lib/locale/"; }
mkdir -p "$root/var/spool/cron/crontabs"; chmod 1777 "$root/var/spool/cron" "$root/var/spool/cron/crontabs"
cat > "$root/usr/bin/crontab" <<'EOF'       # the real one needs root and PAM
#!/bin/bash
f=/var/spool/cron/$(id -un)
while getopts :u:lrei o; do case $o in l) exec cat "$f";; r) exec rm -f "$f";; e) exit 0;; esac; done
shift $((OPTIND - 1)); exec cat -- "${1:--}" > "$f"
EOF
chmod 755 "$root/usr/bin/crontab"
m=$(find /usr/share/misc/magic.mgc /usr/share/file/magic.mgc -maxdepth 0 2>/dev/null | sed -n 1p || true); [ -z "$m" ] || install -Dm644 "$m" "$root$m"
add openssl 2>/dev/null || echo "mkroot: no openssl, so the report can't look inside encrypted connections." >&2
# Windows: Xvfb draws into memory, and the host shows that memory. Optional.
x=$(type -P Xvfb || true)
if [ -z "$x" ] && [ ! -d "$here/build/rpms" ] && type -P dnf >/dev/null; then       # Fedora: fetch them here, nothing is installed
  mkdir -p "$here/build/rpms"; (cd "$here/build/rpms" && dnf -q download --arch x86_64 xorg-x11-server-Xvfb xterm) || true
fi
if [ -z "$x" ] && rpm=$(ls "$here"/build/rpms/xorg-x11-server-Xvfb-*.rpm 2>/dev/null | sed -n 1p) && [ -n "$rpm" ]; then
  mkdir -p "$here/build/x"; (cd "$here/build/x" && for r in ../rpms/*.rpm; do rpm2cpio "$r" | cpio -idum --quiet; done); x=$here/build/x/usr/bin/Xvfb
fi
if [ -n "$x" ]; then
  cp -L "$x" "$root/usr/bin/Xvfb"; libs "$x"; add xkbcomp; mkdir -p "$root/usr/share/X11"; cp -rL /usr/share/X11/xkb "$root/usr/share/X11/"
  for l in libX11.so.6 libXtst.so.6; do f=$(ldconfig -p | awk -v l=$l '$1==l && !n++{print $NF}'); [ -n "$f" ] || { echo "mkroot: windows need $l (Debian and Ubuntu: apt install libxtst6)" >&2; exit 1; }; cp -L "$f" "$root/usr/lib64/"; libs "$f"; done
  for a in mupdf xterm; do
    p=$(type -P $a || true); [ -n "$p" ] && [ "$(head -c2 "$p")" = '#!' ] && { echo "mkroot: $a here is only a script that needs OpenGL, so it is left out and $([ $a = mupdf ] && echo PDFs || echo it) won't open." >&2; continue; }
    add $a 2>/dev/null || { [ -x "$here/build/x/usr/bin/$a" ] && cp "$here/build/x/usr/bin/$a" "$root/usr/bin/" && libs "$here/build/x/usr/bin/$a"; } || true; done
fi
[ -n "$x" ] || echo "mkroot: no Xvfb, so programs run without windows. Install it (Debian and Ubuntu: apt install xvfb x11-xkb-utils libxtst6) and run make again." >&2
v=$(python3 -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
std=$(python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
mkdir -p "$root$std"
tar -C "$std" --exclude=test --exclude=site-packages --exclude=idlelib --exclude=tkinter --exclude=ensurepip --exclude='config-*' \
    --exclude='*.opt-[12].pyc' -cf - . | tar -C "$root$std" -xf -
for so in "$std"/lib-dynload/*.so; do libs "$so"; done
for l in libnss_files libnss_dns libresolv; do cp -L /usr/lib64/$l.so.2 "$root/usr/lib64/" 2>/dev/null || cp -L /lib/x86_64-linux-gnu/$l.so.2 "$root/usr/lib64/" 2>/dev/null || true; done
printf 'root:x:0:0::/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\ndisplay:x:1001:1001::/run/fb:/bin/false\n' > "$root/etc/passwd"
printf 'root:x:0:\nuser:x:1000:\n' > "$root/etc/group"
echo 'nameserver 10.0.0.1' > "$root/etc/resolv.conf"; echo '127.0.0.1 localhost laptop' > "$root/etc/hosts"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' > "$root/etc/nsswitch.conf"; echo laptop > "$root/etc/hostname"
install -m755 "$here/guest/init.py" "$root/init"; for f in internet look push; do install -Dm644 "$here/guest/$f.py" "$root/usr/lib/airlock/$f.py"; done; install -Dm644 "$here/habits.py" "$root/usr/lib/airlock/habits.py"; install -Dm644 "$here/guest/push.sh" "$root/usr/lib/airlock/push.sh"
size=$(du -sm "$root" | cut -f1); [ "$size" -lt 380 ] || { echo "mkroot: the guest came out at $size MB and has room for 380. The biggest parts:" >&2; du -xm --max-depth=4 "$root" | sort -n | tail -8 >&2; exit 1; }
(cd "$root" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet | gzip -1) > "$out"
echo "$out: $(du -h "$out" | cut -f1) ($v)"
