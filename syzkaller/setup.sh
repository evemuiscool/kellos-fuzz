#!/usr/bin/env bash
# Set up syzkaller for Kellos: clone it at the version kellos.patch is for, patch and
# build it, and make an ssh key, a guest disk that accepts it, and a config.
#
#   syzkaller/setup.sh            into syzkaller/work (or set SYZ=dir); then syzkaller/run.sh
#
# Needs go, /dev/kvm, qemu, e2fsprogs, and a Kellos checkout (KELLOS=dir, default ../kellos)
# with Dropbear in its image (tools/build-dropbear.sh).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
KELLOS="$(cd "${KELLOS:-$here/../../kellos}" && pwd)"
SYZ="${SYZ:-$here/work}"
REV=771671afae0fcf76316d81f3af832ea2994c4025
export PATH="$PATH:/sbin:/usr/sbin"
mkdir -p "$SYZ/workdir"; SYZ="$(cd "$SYZ" && pwd)"; cd "$SYZ"

if [ ! -d syzkaller ]; then
    git init -q syzkaller
    git -C syzkaller fetch -q --depth 1 https://github.com/google/syzkaller.git $REV
    git -C syzkaller checkout -q FETCH_HEAD
    git -C syzkaller apply "$here/kellos.patch"
fi

[ -f key ] || ssh-keygen -q -t ed25519 -N '' -C syzkaller -f key
"$KELLOS/tools/mkdisk.sh" disk.img
cat > hook.sh <<H
# Fuzzing image: let syzkaller log in over ssh.
if [ ! -e /root/.ssh/authorized_keys ]; then
    mkdir -p /root/.ssh && chmod 700 /root/.ssh
    echo '$(cat key.pub)' > /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    kellos-sshd start
fi
H
debugfs -w -f - disk.img >/dev/null 2>&1 <<C
mkdir etc
mkdir etc/profile.d
write hook.sh etc/profile.d/zz-syz.sh
C
debugfs -R 'stat /etc/profile.d/zz-syz.sh' disk.img 2>/dev/null | grep -q 'Type: regular' || { echo "could not write the login hook to disk.img" >&2; exit 1; }

cat > kellos.cfg <<C
{
	"name": "kellos",
	"target": "linux/amd64",
	"type": "kellos",
	"http": "127.0.0.1:56741",
	"workdir": "$SYZ/workdir",
	"syzkaller": "$SYZ/syzkaller",
	"kernel_obj": "$KELLOS/target/kcov/obj",
	"kernel_src": "$KELLOS",
	"image": "$KELLOS/target/kcov/kellos.img",
	"sshkey": "$SYZ/key",
	"sandbox": "none",
	"cover": true,
	"procs": 2,
	"vm": {
		"count": 1,
		"cpu": 2,
		"mem": 2048,
		"image_device": "drive index=0,media=disk,format=raw,file=",
		"qemu_args": "-enable-kvm -cpu host,migratable=off -machine q35 -drive file=$SYZ/disk.img,format=raw,index=1,media=disk -no-shutdown"
	}
}
C
echo "ready: KELLOS=$KELLOS SYZ=$SYZ $here/run.sh"
