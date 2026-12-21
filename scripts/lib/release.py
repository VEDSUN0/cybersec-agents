"""Verify and install one binary from a release archive, for scripts/install-scanners.sh.

Standard library only. Run with python -I.

  release.py install ARCHIVE SHA256 ASSET MEMBER DEST
      Check ARCHIVE's SHA-256 against SHA256, the pinned hash from
      scripts/lib/scanner-pins.txt, before opening it. Then read only the
      regular file named exactly MEMBER from the .tar.gz or .zip, and write it
      to DEST with mode 755 through a temp file in DEST's directory.

Exit codes: 0 installed; 1 any other failure; 2 usage; 3 SHA-256 mismatch.
Nothing is written on any failure.
"""

import hashlib
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
import zlib

SHA256_RE = re.compile(r"[0-9a-f]{64}")
CHUNK = 1 << 20
EXIT_MISMATCH = 3


class ReleaseError(Exception):
    pass


class MismatchError(ReleaseError):
    pass


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def only(matches, member):
    if len(matches) != 1:
        raise ReleaseError("archive has %d entries named %s, want 1" % (len(matches), member))
    return matches[0]


def copy_member(archive, asset, member, out):
    if asset.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tar:
            info = only([m for m in tar.getmembers() if m.name == member], member)
            src = tar.extractfile(info) if info.isreg() else None
            if src is None:
                raise ReleaseError("%s in the archive is not a regular file" % member)
            with src:
                shutil.copyfileobj(src, out, CHUNK)
    elif asset.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            info = only([i for i in zf.infolist() if i.filename == member], member)
            mode = info.external_attr >> 16
            if info.is_dir() or (stat.S_IFMT(mode) and not stat.S_ISREG(mode)):
                raise ReleaseError("%s in the archive is not a regular file" % member)
            with zf.open(info) as src:
                shutil.copyfileobj(src, out, CHUNK)
    else:
        raise ReleaseError("unsupported archive type: %s" % asset)


def install(archive, want, asset, member, dest):
    if not SHA256_RE.fullmatch(want):
        raise ReleaseError("expected SHA-256 must be 64 lowercase hex characters")
    got = file_sha256(archive)
    if got != want:
        raise MismatchError("SHA-256 mismatch for %s: expected %s, got %s" % (asset, want, got))
    fd, tmp = tempfile.mkstemp(prefix=".%s." % os.path.basename(dest), dir=os.path.dirname(dest))
    try:
        with os.fdopen(fd, "wb") as out:
            copy_member(archive, asset, member, out)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv):
    if len(argv) != 6 or argv[0] != "install":
        print("usage: release.py install ARCHIVE SHA256 ASSET MEMBER DEST", file=sys.stderr)
        return 2
    try:
        install(*argv[1:])
    except MismatchError as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return EXIT_MISMATCH
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error,
            ReleaseError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
