#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
scratch="${1:A}"
output="${2:A}"
sdk="${3:?macOS SDK required}"
openssl="${4:A}"
architecture="${SSH_HUB_ARCH:-$(uname -m)}"
[[ "$architecture" == arm64 || "$architecture" == x86_64 ]]
version=9.0.3
archive="$scratch/ffmpeg-$version.tar.xz"
checksum=ca9648b3add91f598ae8fecdddc18d8e58adc210efff22fd14a3ed39664aa7da
patch="$PWD/Helpers/Stream/FFmpeg.patch"
mkdir -p "$scratch"
if [[ ! -f "$archive" ]]; then
    staged="$archive.partial.$$"
    trap 'rm -f -- "$staged"' EXIT
    curl --fail --location --retry 3 "https://ffmpeg.org/releases/ffmpeg-$version.tar.xz" -o "$staged"
    [[ "$(shasum -a 256 "$staged" | cut -d ' ' -f 1)" == "$checksum" ]]
    mv "$staged" "$archive"
fi
[[ "$(shasum -a 256 "$archive" | cut -d ' ' -f 1)" == "$checksum" ]]
revision="$(shasum -a 256 "$0" "$patch" | shasum -a 256 | cut -c 1-16)"
build="$scratch/$architecture-$revision"
mkdir -p "$build"
source="$build/ffmpeg-$version"
target_flags=(-arch "$architecture" -isysroot "$sdk" -mmacosx-version-min=14.0)
if [[ ! -f "$build/.configured" ]]; then
    tar -xJf "$archive" -C "$build"
    patch -d "$source" -p1 --batch < "$patch"
    (cd "$build"
    PKG_CONFIG_PATH= "$source/configure" --arch="$architecture" --target-os=darwin --enable-cross-compile --cc=clang --pkg-config=false \
        --extra-cflags="${target_flags[*]} -I$openssl/include" --extra-ldflags="${target_flags[*]} -L$openssl" \
        --disable-autodetect --disable-everything --disable-programs --disable-doc --disable-debug \
        --disable-avdevice --disable-avfilter --disable-swresample --disable-x86asm --disable-shared --enable-static \
        --enable-version3 --enable-openssl --enable-demuxer=rtsp --enable-protocol=tcp,tls \
        --enable-decoder=h264,hevc,mjpeg --enable-parser=h264,hevc,mjpeg)
    touch "$build/.configured"
fi
make -s -C "$build" -j"${SSH_HUB_BUILD_JOBS:-6}" libavformat/libavformat.a libavcodec/libavcodec.a libavutil/libavutil.a libswscale/libswscale.a
object="$scratch/SSHStream-$architecture.o"
clang "${target_flags[@]}" -O2 -Wall -Wextra -Werror -I"$source" -I"$build" -c Helpers/Stream/StreamHelper.c -o "$object"
clang "${target_flags[@]}" "$object" \
    "$build/libavformat/libavformat.a" "$build/libavcodec/libavcodec.a" \
    "$build/libswscale/libswscale.a" "$build/libavutil/libavutil.a" "$openssl/libssl.a" "$openssl/libcrypto.a" \
    -o "$output"
if otool -L "$output" | tail -n +2 | rg '/opt/homebrew|/usr/local|/private/tmp|/Users/'; then exit 1; fi
cp "$source/COPYING.LGPLv3" "$scratch/FFmpeg-LICENSE.txt"
cp "$source/COPYING.GPLv3" "$scratch/FFmpeg-GPLv3.txt"
