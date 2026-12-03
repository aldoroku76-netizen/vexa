# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_dynamic_libs

block_cipher = None

a = Analysis(
    ['src/vexa/__main__.py'],
    pathex=['src'],
    binaries=collect_dynamic_libs('capstone'),
    datas=[
        ('assets', 'assets'),
        ('src/vexa/ui/web', 'src/vexa/ui/web'),
    ],
    hiddenimports=[
        'pefile',
        'psutil',
        'win32api',
        'win32con',
        'win32security',
        'win32process',
        'capstone',
        'webview',
        'webview.platforms.edgechromium',
        'clr',
        'pythonnet',
        'bottle',
        'proxy_tools',
        'vexa',
        'vexa.cli',
        'vexa.app_gui',
        'vexa.pe_bear_doc',
        'vexa.sec_auditor_core',
        'vexa.pe_deep_auditor',
        'vexa.win_forensics',
        'vexa.report_generator',
        'vexa.help_content',
        'vexa.resource_resolver',
        'vexa.utils',
        'vexa.utils.paths',
        'vexa.win_integration',
        'vexa.core',
        'vexa.core.evidence_explainer',
        'vexa.core.folder_scanner',
        'vexa.core.memory_scanner',
        'vexa.core.mitre_mapper',
        'vexa.core.orchestrator',
        'vexa.core.report_exporter',
        'vexa.core.string_ioc_extractor',
        'vexa.core.unpacker_engine',
        'vexa.ui',
        'vexa.ui.web_bridge',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

# Exclude redundant downloadable .zip archives inside bin/ while keeping base_library.zip intact.
a.datas = [
    entry
    for entry in a.datas
    if not (
        entry[0].replace("\\", "/").lower().startswith("bin/")
        and entry[0].lower().endswith(".zip")
    )
]
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='VEXA_Forensic_Suite',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon='assets/vexa_logo.ico',
)
