"""Brand injection tests: exact original PNG bytes and safe CSS fallback."""
import hashlib
import struct
import zlib

import pytest
from fastapi.testclient import TestClient

from backend.main import app
from scripts.install_branding import install_branding, BrandAssetError, _css


def png(width=128, height=128):
    def chunk(kind, data):
        return (struct.pack(">I",len(data)) + kind + data +
                struct.pack(">I",zlib.crc32(kind+data)&0xFFFFFFFF))
    header=b"\x89PNG\r\n\x1a\n"
    ihdr=struct.pack(">IIBBBBB",width,height,8,6,0,0,0)
    scan=b"".join(b"\x00" + b"\x00\x00\x00\x00"*width for _ in range(height))
    return header+chunk(b"IHDR",ihdr)+chunk(b"IDAT",zlib.compress(scan))+chunk(b"IEND",b"")


def test_brand_slots_are_present_with_accessible_fallback_and_no_external_asset():
    client=TestClient(app)
    response=client.get("/")
    assert response.status_code==200
    assert "THE GUARD — go to overview" in response.text
    assert 'class="brand-art"' in response.text
    assert 'class="hub-brand-art"' in response.text
    assert '<link rel="stylesheet" href="/assets/brand-custom.css">' in response.text
    css=client.get("/assets/brand-custom.css")
    assert css.status_code==200
    assert ".brand-art,.hub-brand-art{display:none;}" in css.text


def test_original_asset_can_be_installed_unchanged(tmp_path):
    root=tmp_path/"project"
    frontend=root/"frontend"
    frontend.mkdir(parents=True)
    (frontend/"index.html").write_text("<html></html>",encoding="utf-8")
    source=tmp_path/"original logo.png"
    raw=png()
    source.write_bytes(raw)
    result=install_branding(source,project_root=root)
    asset=frontend/"assets"/"guard-emblem.png"
    css=frontend/"assets"/"brand-custom.css"
    assert asset.read_bytes()==raw
    assert result["sha256"]==hashlib.sha256(raw).hexdigest()
    assert result["source_preserved"] and not result["network_access"]
    assert "background-image:url('/assets/guard-emblem.png')" in css.read_text()
    assert "linear-gradient" not in css.read_text()
    with pytest.raises(FileExistsError):
        install_branding(source,project_root=root)
    assert install_branding(source,project_root=root,replace=True)["source_preserved"]


@pytest.mark.parametrize("name,payload",[
    ("bad.svg",b"<svg onload='alert(1)'/>"),
    ("bad.png",b"fake logo file"),
    ("bad.webp",b"RIFFxBADWEBP"),
    ("bad.png",png(16,16)),
])
def test_reject_bad_or_unsafe_source(tmp_path,name,payload):
    folder=tmp_path/"project"
    (folder/"frontend").mkdir(parents=True)
    (folder/"frontend"/"index.html").write_text("test")
    source=tmp_path/name
    source.write_bytes(payload)
    with pytest.raises(BrandAssetError):
        install_branding(source,project_root=folder)
    assert not (folder/"frontend"/"assets"/"brand-custom.css").exists()
