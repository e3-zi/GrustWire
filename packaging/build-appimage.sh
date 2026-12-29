#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPDIR="$ROOT/AppDir"
DIST="$ROOT/dist"
RA_APP="$ROOT/gui-qt6/build/ra-app"
RA_CLI="$ROOT/rust-anything/target/release/ra-cli"
STORAGE_DB="$ROOT/extracted/\$APPDATA/GlassWire/share/storage.db"
QT_PLUGINS="/usr/lib/x86_64-linux-gnu/qt6/plugins"

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/lib" "$APPDIR/usr/plugins" "$APPDIR/usr/share/rust-anything" "$APPDIR/usr/share/metainfo" "$APPDIR/usr/share/applications" "$DIST"

cp "$RA_APP" "$APPDIR/usr/bin/ra-app"
cp "$RA_CLI" "$APPDIR/usr/bin/ra-cli"
if [ -f "$STORAGE_DB" ]; then
    cp "$STORAGE_DB" "$APPDIR/usr/share/rust-anything/storage.db"
fi
cp "$ROOT/packaging/grustwire.desktop" "$APPDIR/grustwire.desktop"
cp "$ROOT/packaging/grustwire.desktop" "$APPDIR/usr/share/applications/grustwire.desktop"
cp "$ROOT/packaging/grustwire.png" "$APPDIR/grustwire.png"
cp "$ROOT/packaging/io.github.e3_zi.GrustWire.appdata.xml" "$APPDIR/usr/share/metainfo/io.github.e3_zi.GrustWire.appdata.xml"

cat > "$APPDIR/usr/bin/qt.conf" << 'EOF'
[Paths]
Plugins = ../plugins
Libraries = ../lib
EOF

for grp in platforms imageformats iconengines platformthemes wayland-shell-integration wayland-decoration-client tls; do
    if [ -d "$QT_PLUGINS/$grp" ]; then
        cp -a "$QT_PLUGINS/$grp" "$APPDIR/usr/plugins/"
    fi
done

SKIP_RE='^(libc\.|libm\.|libdl\.|libpthread\.|librt\.|libgcc_s\.|libstdc\+\+\.|ld-linux|libGL\.|libGLX\.|libEGL\.|libOpenGL\.|libdrm\.|libwayland-client\.|libwayland-cursor\.|libwayland-egl\.|libX11\.|libxcb\.|libfontconfig\.|libfreetype\.|libharfbuzz\.|libglib-2\.0\.|libgobject-2\.0\.|libdbus-1\.|libexpat\.|libz\.)'

copy_deps() {
    local target="$1"
    ldd "$target" 2>/dev/null | awk '/=> \// {print $3}' | while read -r lib; do
        [ -f "$lib" ] || continue
        local base
        base="$(basename "$lib")"
        if [[ "$base" =~ $SKIP_RE ]]; then
            continue
        fi
        if [ ! -e "$APPDIR/usr/lib/$base" ]; then
            cp -L "$lib" "$APPDIR/usr/lib/$base"
        fi
    done
}

copy_deps "$APPDIR/usr/bin/ra-app"
copy_deps "$APPDIR/usr/bin/ra-cli"
for so in "$APPDIR/usr/plugins"/*/*.so; do
    [ -f "$so" ] && copy_deps "$so"
done

# Qt's OpenSSL TLS backend loads libssl/libcrypto at runtime via dlopen, so ldd on
# the plugin does not list them. Bundle the host OpenSSL 3 libraries explicitly.
for libname in libssl.so.3 libcrypto.so.3; do
    libpath="$(ldconfig -p 2>/dev/null | awk -v n="$libname" '$1 == n && !seen {print $NF; seen=1}')"
    if [ -n "$libpath" ] && [ -f "$libpath" ]; then
        cp -L "$libpath" "$APPDIR/usr/lib/$libname"
        copy_deps "$libpath"
        echo "Bundled $libname from $libpath"
    else
        echo "WARNING: $libname not found; TLS may fail on hosts without OpenSSL 3" >&2
    fi
done

# libbpf is dlopen'ed at runtime by the optional root eBPF collector.
for libname in libbpf.so.0 libelf.so.1; do
    libpath="$(ldconfig -p 2>/dev/null | awk -v n="$libname" '$1 == n && !seen {print $NF; seen=1}')"
    if [ -n "$libpath" ] && [ -f "$libpath" ]; then
        cp -L "$libpath" "$APPDIR/usr/lib/$libname"
        copy_deps "$libpath"
        echo "Bundled $libname from $libpath"
    else
        echo "WARNING: $libname not found; eBPF collector will fall back to procfs" >&2
    fi
done

cat > "$APPDIR/AppRun" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
APPDIR="$(dirname "$(readlink -f "$0")")"
if [ -f "$APPDIR/usr/share/rust-anything/storage.db" ]; then
    export RA_STORAGE_DB="$APPDIR/usr/share/rust-anything/storage.db"
fi
export LD_LIBRARY_PATH="$APPDIR/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="$APPDIR/usr/plugins"

if [ -z "${QT_QPA_PLATFORM:-}" ] && [ -n "${DISPLAY:-}" ]; then
    export QT_QPA_PLATFORM=xcb
fi

if [[ " $* " == *" --cli "* ]]; then
    ARGS=()
    for a in "$@"; do
        [ "$a" = "--cli" ] && continue
        ARGS+=("$a")
    done
    exec "$APPDIR/usr/bin/ra-cli" "${ARGS[@]}"
fi
exec "$APPDIR/usr/bin/ra-app" "$@"
EOF
chmod +x "$APPDIR/AppRun" "$APPDIR/usr/bin/ra-app" "$APPDIR/usr/bin/ra-cli"

if command -v appimagetool >/dev/null 2>&1; then
    APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 appimagetool "$APPDIR" "$DIST/GrustWire-x86_64.AppImage"
    chmod +x "$DIST/GrustWire-x86_64.AppImage"
    echo "Built $DIST/GrustWire-x86_64.AppImage"
fi
