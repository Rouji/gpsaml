#!/usr/bin/env bash
# Build libopenconnect.so (arm64-v8a, OpenSSL backend, JNI) for the app.
# Requires: Android NDK r30 (ANDROID_NDK_ROOT), autoconf/automake/libtool.
# Output: app/src/main/jniLibs/arm64-v8a/libopenconnect.so
# One small patch (openconnect-saml-passwd.patch) adds the passwd/portal
# cookie form fields some gateways require alongside the SAML cookie.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_ROOT=$PWD

NDK=${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT}
NDK_BIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
export PATH="$NDK_BIN:$PATH"
export ANDROID_NDK_ROOT=$NDK
SYSROOT=$PWD/native/work/sysroot
WORK=$PWD/native/work
rm -rf "$WORK"; mkdir -p "$WORK"

# --- OpenSSL 3.4.1 (static) ---
curl -fsL https://www.openssl.org/source/openssl-3.4.1.tar.gz -o "$WORK/openssl.tar.gz"
tar xf "$WORK/openssl.tar.gz" -C "$WORK"
cd "$WORK/openssl-3.4.1"
./Configure android-arm64 -D__ANDROID_API__=26 --prefix="$SYSROOT" \
    -no-shared -no-tests -no-docs
make -j"$(nproc)" && make install

# --- libxml2 2.13.9 (static, -fPIC) ---
curl -fsL https://download.gnome.org/sources/libxml2/2.13/libxml2-2.13.9.tar.xz -o "$WORK/libxml2.tar.xz"
tar xf "$WORK/libxml2.tar.xz" -C "$WORK"
cd "$WORK/libxml2-2.13.9"
./configure --host=aarch64-linux-android --prefix="$SYSROOT" \
    --disable-shared --enable-static --with-pic --without-python \
    --without-http --without-ftp --without-legacy --without-catalog \
    --without-schematron --without-valid --without-xinclude --without-xpath \
    --without-xptr --without-zlib --without-lzma --without-iconv --without-threads \
    CC=aarch64-linux-android26-clang CFLAGS="-O2 -fPIC -D__ANDROID_API__=26"
make -j"$(nproc)" && make install

# --- openconnect (static, JNI stubs) ---
git clone --depth 1 https://github.com/openconnect/openconnect.git "$WORK/openconnect"
cd "$WORK/openconnect"
patch -p1 < "$REPO_ROOT/native/openconnect-saml-passwd.patch"
./autogen.sh
PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig" ./configure \
    --host=aarch64-linux-android --prefix="$SYSROOT" \
    --with-openssl="$WORK/openssl-3.4.1" --without-gnutls --without-lz4 \
    --with-java="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include" \
    --enable-jni-standalone --disable-shared --enable-static \
    --without-stoken --without-gssapi --without-libproxy \
    --without-libpskc --without-libpcsclite \
    CC=aarch64-linux-android26-clang CFLAGS="-O2 -fPIC -D__ANDROID_API__=26"
make -j"$(nproc)"

# Link a shared library from the static archive + static deps.
mkdir -p "$REPO_ROOT/app/src/main/jniLibs/arm64-v8a"
aarch64-linux-android26-clang -shared -fPIC -Wl,-soname,libopenconnect.so \
    -o "$REPO_ROOT/app/src/main/jniLibs/arm64-v8a/libopenconnect.so" \
    -Wl,--whole-archive .libs/libopenconnect.a -Wl,--no-whole-archive \
    "$WORK/openssl-3.4.1/libcrypto.a" "$WORK/openssl-3.4.1/libssl.a" \
    "$WORK/libxml2-2.13.9/.libs/libxml2.a" -ldl -lz -lm
echo "built $REPO_ROOT/app/src/main/jniLibs/arm64-v8a/libopenconnect.so"
