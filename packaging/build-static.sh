#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build a release tarball with static binaries (ALSA backend, RAATflector client
# and server) from a commit.
# usage: packaging/build-static.sh <x86_64|aarch64|armhf> <out-dir> [commit]
#
# x86_64 and aarch64 are built with musl in an Alpine container (docker; a
# foreign architecture needs qemu's binfmt handler). armhf is cross-built with
# the toolchain in $TOOLCHAIN (Arm GNU 8.2-2018.08, glibc), as on the R26.
set -eu

ARCH=$1
OUT=$(realpath "$2")
REF=${3:-HEAD}
cd "$(dirname "$0")/.."
VER=$(git show "$REF:src/raat_endpoint.h" | sed -n 's/^#define RAAT_ENDPOINT_VERSION "\(.*\)"/\1/p')
NAME=raat-endpoint-$VER-linux-$ARCH

# runs in an empty directory with the source tree in it: build, then collect
collect() {
	mkdir -p "out/$NAME/licenses"
	cp "src/build/$1/raat-endpoint.stripped" "out/$NAME/raat-endpoint"
	cp "src/build/$1/raatflector" "out/$NAME/raatflector"
	"$2" "out/$NAME/raatflector"
	cp -r README.md LICENSE packaging "out/$NAME/"
	rm -r "out/$NAME/packaging/arch" "out/$NAME/packaging/licenses" "out/$NAME/packaging/build-static.sh"
	cp src/third_party/cjson/LICENSE "out/$NAME/licenses/cJSON"
	awk '/^\/\*{20}/ {f=1; next} f && /^\*{20}/ {exit} f {sub(/^\* ?/, ""); print}' \
		src/third_party/lua-5.3.6/lua.h >"out/$NAME/licenses/Lua"
	cp "src/build/$1-deps/build-alsa"/alsa-lib-*/COPYING "out/$NAME/licenses/alsa-lib"
}

case $ARCH in
x86_64 | aarch64)
	[ "$ARCH" = x86_64 ] && PLATFORM=linux/amd64 || PLATFORM=linux/arm64
	git archive "$REF" | docker run --rm -i --platform "$PLATFORM" alpine:3.25 sh -euc "
		exec 3>&1 >&2
		apk add -q build-base curl linux-headers musl-dev tar bzip2
		mkdir /w; cd /w; tar x
		make -C src static RAATFLECTOR=1 -j$(nproc)
		NAME=$NAME
		$(sed -n '/^collect() {/,/^}/p' packaging/build-static.sh)
		collect static strip
		cp packaging/licenses/musl out/$NAME/licenses/
		tar c -C out --owner=0 --group=0 $NAME | gzip -9n >&3" >"$OUT/$NAME.tar.gz.part"
	mv "$OUT/$NAME.tar.gz.part" "$OUT/$NAME.tar.gz"
	;;
armhf)
	WORK=$(mktemp -d)
	trap 'rm -r "$WORK"' EXIT
	git archive "$REF" | tar x -C "$WORK"
	(
		cd "$WORK"
		make -C src armhf TOOLCHAIN="$TOOLCHAIN" RAATFLECTOR=1 -j"$(nproc)"
		collect armhf "$TOOLCHAIN/arm-linux-gnueabihf-strip"
		cp "out/$NAME/licenses/alsa-lib" "out/$NAME/licenses/glibc" # LGPL 2.1 as well
	) >&2
	tar c -C "$WORK/out" --owner=0 --group=0 "$NAME" | gzip -9n >"$OUT/$NAME.tar.gz"
	;;
*)
	echo "unknown architecture $ARCH" >&2
	exit 2
	;;
esac
echo "$OUT/$NAME.tar.gz"
