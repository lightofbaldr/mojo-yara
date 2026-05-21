"""file_io.mojo — binary-safe file reading via POSIX FFI.

Mojo 1.0's `open()` builtin rejects non-UTF-8 input, which is a non-starter
for a malware scanner that needs to read arbitrary binary files. We use
`external_call` to the libc open/read/close/lseek primitives directly.

Mirrors the FFI pattern from `lightofbaldr/mojo-http`.
"""

from std.ffi import c_int, c_size_t, external_call
from std.memory import UnsafePointer


comptime O_RDONLY: c_int = 0
comptime AT_FDCWD: c_int = -100   # Linux: "use the current working directory as the base for openat"
comptime READ_CHUNK: Int = 65536


def read_text_file(path: String) raises -> String:
    """Convenience for rule files (which ARE text). Uses the builtin `open()`.

    Returns the file contents as a Mojo String. Raises if the file isn't
    valid UTF-8, which is fine for rule files.
    """
    var f = open(path, "r")
    var s = f.read()
    f.close()
    return s^


def read_binary_file(path: String) raises -> List[UInt8]:
    """Open a file, read it entirely, return the bytes. Binary-safe.

    For the YARA target file (which is arbitrary bytes — PE binaries,
    ELF binaries, raw memory dumps, etc.).

    We use `openat` (not `open`) and `pread` (not `read`) because Mojo's
    stdlib already binds the `open`/`read`/`write` symbols internally and
    a duplicate `external_call` declaration triggers a linker conflict.
    Same workaround pattern as mojo-http's use of `recv`/`send`.
    """
    # null-terminate the path
    var path_bytes = path.as_bytes()
    var cpath = List[UInt8]()
    for i in range(len(path_bytes)):
        cpath.append(path_bytes[i])
    cpath.append(UInt8(0))

    # openat(AT_FDCWD, path, O_RDONLY)
    var fd = external_call[
        "openat", c_int,
        c_int, UnsafePointer[UInt8, origin_of(cpath)], c_int,
    ](AT_FDCWD, cpath.unsafe_ptr(), O_RDONLY)
    if Int(fd) < 0:
        raise Error(String("could not open file: ") + path)

    var out = List[UInt8]()
    var chunk = List[UInt8](capacity=READ_CHUNK)
    for _ in range(READ_CHUNK):
        chunk.append(0)

    var offset: Int = 0
    while True:
        # pread(fd, buf, count, offset) — leaves the fd's seek position alone, but
        # also doesn't conflict with stdlib's `read` binding.
        var n = external_call[
            "pread", c_size_t,
            c_int, UnsafePointer[UInt8, origin_of(chunk)], c_size_t, c_size_t,
        ](fd, chunk.unsafe_ptr(), c_size_t(READ_CHUNK), c_size_t(offset))
        var got = Int(n)
        if got <= 0:
            break
        for i in range(got):
            out.append(chunk[i])
        offset += got

    _ = external_call["close", c_int, c_int](fd)
    return out^
