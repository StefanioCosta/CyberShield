# main.py
from ui import CyberShieldUI
import ttkbootstrap as ttk

def main():
    app = ttk.Window(themename="flatly")  # default theme; UI supports switching
    CyberShieldUI(app)
    app.mainloop()

if __name__ == "__main__":
    main()
