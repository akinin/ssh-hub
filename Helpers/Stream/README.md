# SSHStream

SSHStream is a standalone video helper for SSH Hub. It accepts a video URL,
an optional PEM path (required for RTSPS) and an optional TLS name over stdin.
It writes big-endian width and height followed by packed BGRA frames to stdout.
Only the parent application handles the saved video credentials.

The helper uses FFmpeg 9.0.3 under the GNU LGPL version 3 and OpenSSL 3.6.4
under Apache-2.0. `FFmpeg.patch` restricts RTSP redirects to the same origin
and checks the exact TLS certificate selected by the app. The FFmpeg source
archive, helper source, patch, build script and linkable objects for both
architectures ship in `SSHStream-source-and-relink.tar.gz`. See the LGPL,
GPL and OpenSSL notices in the archive and app resources.
Get the [OpenSSL 3.6.4 source](https://github.com/openssl/openssl/releases/download/openssl-3.6.4/openssl-3.6.4.tar.gz)
with SHA-256 `9bffaa1ad1e07b354c21bd3324ec02fa15579f45a7d0494b3e74bc449b7333ef`.
You may modify and relink the helper, including reverse engineering it to
debug changes to the LGPL libraries.

To compile the helper with modified FFmpeg sources, extract the archive and
apply the desired changes to the sources or to the patch. Repack the source
and update the source checksum in `Scripts/build-stream.sh`. With Apple's
command-line tools, build OpenSSL with
`./Configure darwin64-arm64-cc no-shared no-tests no-module --openssldir=/etc/ssl -mmacosx-version-min=14.0`
and `make build_libs` first. Use `darwin64-x86_64-cc` for Intel and set
`SSH_HUB_ARCH` to the corresponding architecture. Run
`zsh Scripts/build-stream.sh <work-dir> <helper-path> "$(xcrun --show-sdk-path)" <OpenSSL-dir>`
with the repacked archive in the work directory. To reuse the distributed
helper object, use the final `clang` link command in the script with the
distributed object for that architecture in place of its newly built object.
