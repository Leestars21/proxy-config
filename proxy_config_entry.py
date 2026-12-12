"""PyInstaller entry with absolute package imports."""
from proxy_config.__main__ import main

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Proxy Config 启动失败", "错误类别：" + type(error).__name__ + "\n请检查数据目录及使用说明。")
        root.destroy()
        raise SystemExit(1) from None
