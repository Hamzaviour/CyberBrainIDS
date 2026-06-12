"""Add Morph slide transitions to a PowerPoint (.pptx) file via OOXML."""

from __future__ import annotations

import re
import shutil
import sys
import zipfile
from pathlib import Path

# Morph transition block (slides 2+). Uses p15 morph namespace with fade fallback.
MORPH_TRANSITION = (
    '<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">'
    '<mc:Choice Requires="p14">'
    '<p:transition spd="med" xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main" p14:dur="1200">'
    '<p15:morph xmlns:p15="http://schemas.microsoft.com/office/powerpoint/2015/09/main" option="byObject"/>'
    '</p:transition>'
    '</mc:Choice>'
    '<mc:Fallback>'
    '<p:transition spd="med"><p:fade/></p:transition>'
    '</mc:Fallback>'
    '</mc:AlternateContent>'
)


def add_morph_to_slide(xml_text: str) -> str:
    if "morph" in xml_text or "p15:morph" in xml_text:
        return xml_text

    marker = "</p:clrMapOvr></p:sld>"
    if marker in xml_text:
        return xml_text.replace(marker, f"</p:clrMapOvr>{MORPH_TRANSITION}</p:sld>")

    return xml_text.replace("</p:sld>", f"{MORPH_TRANSITION}</p:sld>")


def process_pptx(pptx_path: Path, output_path: Path | None = None) -> int:
    if output_path is None:
        output_path = pptx_path

    work_dir = pptx_path.parent / f".{pptx_path.stem}_morph_work"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    with zipfile.ZipFile(pptx_path, "r") as zin:
        zin.extractall(work_dir)

    slides_dir = work_dir / "ppt" / "slides"
    updated = 0
    slide_files = sorted(
        slides_dir.glob("slide*.xml"),
        key=lambda p: int(re.search(r"slide(\d+)", p.name).group(1)),
    )

    for slide_file in slide_files:
        slide_num = int(re.search(r"slide(\d+)", slide_file.name).group(1))
        if slide_num == 1:
            continue

        original = slide_file.read_text(encoding="utf-8")
        modified = add_morph_to_slide(original)
        if modified != original:
            slide_file.write_text(modified, encoding="utf-8")
            updated += 1

    temp_zip = pptx_path.parent / f".{pptx_path.stem}_morph_tmp.zip"
    if temp_zip.exists():
        temp_zip.unlink()

    with zipfile.ZipFile(temp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for file_path in sorted(work_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(work_dir).as_posix()
                zout.write(file_path, arcname)

    if output_path.resolve() == pptx_path.resolve():
        backup = pptx_path.with_suffix(pptx_path.suffix + ".bak")
        if not backup.exists():
            shutil.copy2(pptx_path, backup)

    if output_path.exists():
        output_path.unlink()
    shutil.move(str(temp_zip), str(output_path))
    shutil.rmtree(work_dir)
    return updated


def main() -> int:
    target = Path(
        sys.argv[1]
        if len(sys.argv) > 1
        else r"C:\Users\hamza\OneDrive\Desktop\Cyber\Smart-Threat-Detection-with-Natural-Language-Explanations.pptx"
    )
    if not target.exists():
        print(f"File not found: {target}")
        return 1

    count = process_pptx(target)
    print(f"Added morph transitions to {count} slides in: {target}")
    print(f"Backup saved as: {target.with_suffix(target.suffix + '.bak')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
