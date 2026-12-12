"""Read a signed updater archive without extracting it or following its links."""
import pathlib
import plistlib
import struct
import sys
import tarfile


def check(archive, identifier, version):
    root = None
    info = None
    executables = {}
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            path = pathlib.PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("unsafe Mac archive path")
            if not path.parts[0].endswith(".app") or (root and root != path.parts[0]):
                raise ValueError("expected one Mac app bundle")
            root = path.parts[0]
            relative = pathlib.PurePosixPath(*path.parts[1:])
            if not member.isfile():
                continue
            if str(relative) == "Contents/Info.plist":
                if info is not None or member.size > 1024 * 1024:
                    raise ValueError("invalid Mac app metadata")
                info = plistlib.loads(bundle.extractfile(member).read())
            elif relative.parent == pathlib.PurePosixPath("Contents/MacOS") and member.mode & 0o111:
                executables[relative.name] = bundle.extractfile(member).read(32)
    if not info or info.get("CFBundleIdentifier") != identifier or info.get("CFBundleShortVersionString") != version:
        raise ValueError("Mac app identity/version differs")
    header = executables.get(info.get("CFBundleExecutable"), b"")
    if len(header) < 32 or struct.unpack_from("<II", header) != (0xFEEDFACF, 0x0100000C) or struct.unpack_from("<I", header, 12)[0] != 2:
        raise ValueError("Mac updater requires an arm64 executable")


if __name__ == "__main__":
    try:
        check(*sys.argv[1:])
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
