from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--internal-flclash-check":
        from .adapters import internal_flclash_check
        raise SystemExit(internal_flclash_check(sys.argv[2:]))
    parser = argparse.ArgumentParser(description="Proxy Config 本地桌面配置生成器")
    parser.add_argument("--demo", action="store_true", help="虚构数据演示，不读取私人数据或发出订阅请求")
    parser.add_argument("--data-dir", type=Path, help="本机私人数据目录")
    parser.add_argument("--verify", action="store_true", help="执行脱敏的独立本机验收")
    parser.add_argument("--core-path", type=Path, help="验收使用的已安装内核")
    parser.add_argument("--target", choices=["mihomo", "flclash", "verge"], default="mihomo")
    args = parser.parse_args()
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
    root = args.data_dir or Path(os.environ.get("PROXY_CONFIG_DATA_DIR", str(base / "data" / "proxy-config")))
    if args.demo and not args.data_dir:
        root = Path(tempfile.mkdtemp(prefix="proxy-config-demo-"))
    if args.verify:
        from .verify import verify
        result = verify(root, args.demo, args.core_path, args.target)
        import json
        if sys.stdout is not None:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            import tkinter as tk
            from tkinter import messagebox
            popup = tk.Tk()
            popup.withdraw()
            messagebox.showinfo("Proxy Config 本机验收", ("内核校验通过" if result.get("success") else "验收未通过，请检查报告") + "\n脱敏报告：" + str(root / "acceptance.json"))
            popup.destroy()
        raise SystemExit(0 if result.get("success") else 1)
    from .app import run
    run(root, args.demo)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Proxy Config 启动失败", "错误类别：" + type(error).__name__ + "\n请检查本机 Python 依赖、数据目录和使用说明。")
        root.destroy()
        raise SystemExit(1) from None
