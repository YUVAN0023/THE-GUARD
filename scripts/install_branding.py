"""Install a user-provided THE GUARD emblem without recreating the artwork.

This is a local *asset installer*, not an image generator or image editor.
Supported: original PNG or WebP (no SVG scripts, no network URLs).
The source bytes are copied unchanged. The default wordmark remains
legible and fallback-safe if no image has been installed.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import tempfile

MAX_BYTES = 4 * 1024 * 1024
PNG_SIG = b"\x89PNG\r\n\x1a\n"
ASSET_NAME = "guard-emblem"
CSS_NAME = "brand-custom.css"


class BrandAssetError(ValueError):
    pass


def validate_asset(source: Path) -> tuple[str, bytes]:
    if not source.is_file() or source.is_symlink():
        raise BrandAssetError("Use a regular image file (not a symlink)")
    if source.suffix.lower() not in (".png", ".webp"):
        raise BrandAssetError("An original .png or .webp image is required")
    if not (32 <= source.stat().st_size <= MAX_BYTES):
        raise BrandAssetError("Logo must be 32 bytes to 4 MiB")
    payload = source.read_bytes()
    if source.suffix.lower() == ".png":
        if (not payload.startswith(PNG_SIG)
                or len(payload) < 33
                or payload[12:16] != b"IHDR"):
            raise BrandAssetError("Not a valid PNG image header")
        width, height = struct.unpack(">II", payload[16:24])
        if not (32 <= width <= 8192 and 32 <= height <= 8192):
            raise BrandAssetError("PNG dimensions must be 32–8192 pixels per side")
        return ".png", payload
    if (len(payload) < 30 or payload[:4] != b"RIFF"
            or payload[8:12] != b"WEBP"
            or int.from_bytes(payload[4:8], "little") + 8 != len(payload)):
        raise BrandAssetError("Not a valid WebP container header")
    return ".webp", payload


def _css(filename: str) -> str:
    return (
        "/* THE GUARD user-supplied exact brand graphic; no external URL. */\n"
        ".brand-art,.hub-brand-art{display:inline-block;flex:none;"
        "background-image:url('/assets/" + filename + "');"
        "background-size:contain;background-position:center;background-repeat:no-repeat;"
        "vertical-align:middle;}\n"
        ".brand-art{width:40px;height:40px;}\n"
        ".hub-brand-art{width:34px;height:34px;}\n"
        ".wordmark .brand-icon,.hub-banner-left .hub-mark{display:none!important;}\n"
        "@media(max-width:600px){.brand-art{width:34px;height:34px}"
        ".hub-brand-art{width:30px;height:30px}}\n"
    )


def install_branding(source: str | Path, *, project_root: str | Path | None = None,
                     replace: bool = False) -> dict:
    # Validate the provided path before resolving; a resolved symlink would
    # otherwise bypass the explicit symlink guard in validate_asset().
    src = Path(source).expanduser()
    suffix, data = validate_asset(src)
    root = (Path(project_root) if project_root is not None else
            Path(__file__).resolve().parents[1]).resolve()
    target_dir = root / "frontend" / "assets"
    if not (root / "frontend" / "index.html").is_file():
        raise BrandAssetError("This directory does not contain THE GUARD frontend")
    target_dir.mkdir(exist_ok=True)
    target = target_dir / (ASSET_NAME + suffix)
    stylesheet = target_dir / CSS_NAME
    if target.exists() and not replace:
        raise FileExistsError("Logo already exists; use --replace to explicitly overwrite")
    # Create the content on the same filesystem before atomically replacing.
    descriptor, temp_name = tempfile.mkstemp(prefix=".guard-brand-", dir=target_dir)
    os.close(descriptor)
    temp = Path(temp_name)
    try:
        temp.write_bytes(data)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)
    css_path = stylesheet.with_name(stylesheet.name + ".tmp")
    try:
        css_path.write_text(_css(target.name), encoding="utf-8")
        os.replace(css_path, stylesheet)
    finally:
        css_path.unlink(missing_ok=True)
    return {
        "logo": str(target),
        "sha256": hashlib.sha256(data).hexdigest(),
        "css": str(stylesheet),
        "source_preserved": True,
        "network_access": False,
        "instruction": "Refresh your local THE GUARD browser; commit both generated files to GitHub if approved.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Install your own PNG/WebP as the local THE GUARD brand mark"
    )
    parser.add_argument("image", type=Path)
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = install_branding(args.image, replace=args.replace)
    except (OSError, BrandAssetError) as exc:
        parser.exit(2, "Brand install rejected: " + str(exc) + "\n")
    print("Installed original THE GUARD brand asset.")
    for key, value in result.items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
