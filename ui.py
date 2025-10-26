# ui.py
import threading, time
import ttkbootstrap as ttkb
from ttkbootstrap.constants import *
from tkinter import messagebox, filedialog
from tkinter import ttk as tkttk
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from collections import defaultdict

from scanner import ensure_oui_database, load_oui_database, arp_scan, scan_ports_and_check
from report import generate_pdf

class CyberShieldUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CyberShield — Monitoramento de Rede Local")
        self.root.geometry("1000x650")
        ensure_oui_database()
        self.oui_map = load_oui_database()
        self.device_vuln_map = {}
        self.traffic = defaultdict(int)
        self.stop_flag = threading.Event()
        self.current_theme = "darkly"
        self.build_ui()

    def build_ui(self):
        top = ttkb.Frame(self.root, padding=8)
        top.pack(fill="x")

        ttkb.Label(top, text="CyberShield", font=("Segoe UI", 18, "bold"), bootstyle="info").pack(side="left", padx=6)
        ttkb.Label(top, text="Rede (CIDR):").pack(side="left", padx=(10,4))
        self.entry_net = ttkb.Entry(top, width=20)
        self.entry_net.insert(0, "192.168.1.0/24")
        self.entry_net.pack(side="left")

        ttkb.Button(top, text="🔍 Varredura", bootstyle=SUCCESS, command=self.start_scan).pack(side="left", padx=6)
        ttkb.Button(top, text="🖨️ Exportar PDF", command=self.export_pdf).pack(side="left", padx=6)
        ttkb.Button(top, text="Tema: Alternar", bootstyle=SECONDARY, command=self.toggle_theme).pack(side="right", padx=6)

        cols = ("ip","mac","hostname","vendor","ports","vulns")
        self.tree = ttkb.Treeview(self.root, columns=cols, show="headings", height=18)
        for c in cols:
            self.tree.heading(c, text=c.upper())
            self.tree.column(c, width=150)
        self.tree.pack(fill="both", expand=True, padx=8, pady=8)
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)

        # Chart area
        frm = ttkb.Frame(self.root)
        frm.pack(fill="both", expand=True, padx=8, pady=8)
        self.fig = Figure(figsize=(8,2))
        self.ax = self.fig.add_subplot(111)
        self.ax.set_title("Tráfego por IP (bytes)")
        self.canvas = FigureCanvasTkAgg(self.fig, master=frm)
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

        # status
        self.status = ttkb.Label(self.root, text="Pronto.", anchor="w")
        self.status.pack(fill="x", padx=8, pady=(0,8))

        # periodic plot updater
        t = threading.Thread(target=self.periodic_plot, daemon=True)
        t.start()

    def toggle_theme(self):
        # alterna entre darkly e flatly
        self.current_theme = "flatly" if self.current_theme == "darkly" else "darkly"
        self.root.style.theme_use(self.current_theme)

    def start_scan(self):
        net = self.entry_net.get().strip()
        self.status.config(text="Iniciando varredura...")
        threading.Thread(target=self.scan_network, args=(net,), daemon=True).start()

    def scan_network(self, net):
        try:
            devices = arp_scan(net, oui_map=self.oui_map)
        except PermissionError:
            messagebox.showerror("Permissão", "Execute como root/administrador para usar Scapy.")
            return
        self.tree.delete(*self.tree.get_children())
        for dev in devices:
            open_ports, banner_map, vulns = scan_ports_and_check(dev["ip"], use_nmap=True, ports="1-1024")
            port_str = ", ".join([f"{p}/{s}" for p,s in open_ports]) if open_ports else ""
            vuln_str = "; ".join([f"{v.get('service','') or ''}:{v.get('risk','')}" for v in vulns]) if vulns else ""
            self.tree.insert("", "end", values=(dev["ip"], dev["mac"], dev["hostname"], dev["vendor"], port_str, vuln_str))
            self.device_vuln_map[dev["ip"]] = vulns
        self.status.config(text=f"Varredura concluída. {len(devices)} dispositivos encontrados.")

    def on_tree_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        ip = vals[0]
        vulns = self.device_vuln_map.get(ip, [])
        if not vulns:
            messagebox.showinfo(f"Vulnerabilidades - {ip}", "Nenhuma vulnerabilidade detectada.")
            return
        details = []
        for v in vulns:
            details.append(f"Porta: {v.get('port')} | Serviço: {v.get('service','')} | Risco: {v.get('risk')}\nNotas: {v.get('notes','')}\nBanner: {v.get('banner','') or '-'}\n")
        messagebox.showwarning(f"Vulnerabilidades - {ip}", "\n".join(details))

    def export_pdf(self):
        path = filedialog.asksaveasfilename(defaultextension='.pdf', filetypes=[('PDF','*.pdf')], initialfile='relatorio_cybershield.pdf')
        if not path:
            return
        devices = []
        for iid in self.tree.get_children():
            ip, mac, hostname, vendor, ports, vulns = self.tree.item(iid)['values']
            devices.append({'ip': ip, 'mac': mac, 'hostname': hostname, 'vendor': vendor, 'ports': ports, 'vulns': vulns})
        generate_pdf(devices, output_path=path)
        messagebox.showinfo('Relatório', f'PDF salvo em: {path}')

    def periodic_plot(self):
        while True:
            try:
                self.ax.clear()
                ips = list(self.traffic.keys())[:10]
                vals = [self.traffic.get(ip, 0) for ip in ips]
                if ips:
                    self.ax.bar(ips, vals)
                self.ax.set_title('Tráfego por IP (bytes)')
                self.ax.tick_params(axis='x', rotation=45)
                self.canvas.draw_idle()
            except Exception:
                pass
            time.sleep(1)
