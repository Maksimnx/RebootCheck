# Сборка одного оконного EXE с логотипом и демонстрационным примером.
from pathlib import Path
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
)

project = Path(SPECPATH)
assets = project / "assets"
analysis = Analysis(
    [str(project / "reboot_gui.py")],
    pathex=[str(project)],
    datas=[
        (str(assets / "makser-logo.png"), "assets"),
        (str(assets / "makser.ico"), "assets"),
        (str(project / "tests" / "fixtures" / "demo.xml"), "tests/fixtures"),
    ],
)
bundle = PYZ(analysis.pure)
version = VSVersionInfo(
    ffi=FixedFileInfo(filevers=(1, 2, 0, 0), prodvers=(1, 2, 0, 0), OS=0x40004, fileType=0x1),
    kids=[
        StringFileInfo([StringTable("041904B0", [
            StringStruct("CompanyName", "MAKSer.lt"),
            StringStruct("FileDescription", "Почему перезагрузился ПК?"),
            StringStruct("FileVersion", "1.2.0"),
            StringStruct("ProductVersion", "1.2.0"),
            StringStruct("ProductName", "RebootCheck"),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x0419, 1200])]),
    ],
)

exe = EXE(
    bundle,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="RebootCheck",
    console=False,
    upx=False,
    icon=str(assets / "makser.ico"),
    version=version,
)
