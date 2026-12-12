# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

root = Path(SPECPATH)
a = Analysis([str(root / 'proxy_config_entry.py')], pathex=[str(root)],
             binaries=[], datas=[(str(root / 'templates' / 'rules.json'), 'templates'),
                                  (str(root / 'docs' / 'legacy.md'), 'docs')],
             hiddenimports=['client', 'psutil'],
             excludes=['numpy', 'pandas', 'scipy', 'matplotlib', 'IPython', 'pytest', 'PyQt5', 'PyQt6'],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='ProxyConfig',
          debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
          console=False, disable_windowed_traceback=True)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='ProxyConfig')
