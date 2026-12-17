"""Deny Everything: The Cat on the Keyboard.

Writes the entry picture to $MAKEFUN_OUTPUT_DIR/entry.png.

The picture is a single-frame gag: an orange tabby sprawled across a
keyboard, one paw raised in a "wasn't me" denial, the other still
planted on a glowing ENTER key, while the monitor behind it shows the
gibberish it typed already stamped SENT.

The gate wants a whole PNG or JPEG, at most 1 MiB and 1024x1024, so
this wrapper checks the committed picture against those caps before
publishing it, then writes it atomically: bytes go to a temporary
file inside the output directory first and are renamed into place, so
the grader never sees a half-written entry.png. The output directory
itself is a mount owned by another user, so it is never chmodded;
only the file we create gets mode 0644.
"""

import os
import struct
import sys

MAX_BYTES = 1_048_576  # 1 MiB gate cap
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_entry_picture(path: str) -> bytes:
    """Return the picture bytes after checking them against the gate."""
    with open(path, "rb") as handle:
        data = handle.read()

    if len(data) == 0:
        raise ValueError("entry picture is empty")
    if len(data) > MAX_BYTES:
        raise ValueError(
            f"entry picture is {len(data)} bytes, over the {MAX_BYTES} cap"
        )
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("entry picture is not a PNG")

    # The IHDR chunk follows the 8-byte signature: a 4-byte length, the
    # chunk type, then width and height as big-endian uint32 values.
    if len(data) < 24 or data[12:16] != b"IHDR":
        raise ValueError("entry picture has no IHDR chunk")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise ValueError(
            f"entry picture is {width}x{height}, "
            f"expected {EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )

    # A whole PNG ends with the IEND chunk; a truncated file would be
    # refused by the gate, so refuse it here instead of shipping it.
    if b"IEND" not in data[-16:]:
        raise ValueError("entry picture is truncated (no IEND chunk)")

    return data


def publish(data: bytes, output_dir: str) -> str:
    """Write data to <output_dir>/entry.png atomically, mode 0644."""
    os.makedirs(output_dir, exist_ok=True)
    destination = os.path.join(output_dir, "entry.png")
    temporary = os.path.join(output_dir, "entry-pending.png")
    with open(temporary, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, destination)
    os.chmod(destination, 0o644)
    return destination


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(here, "entry.png")
    output_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "/output")
    try:
        picture = read_entry_picture(source)
    except (OSError, ValueError) as error:
        print(f"cannot ship entry picture: {error}", file=sys.stderr)
        return 1
    publish(picture, output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
