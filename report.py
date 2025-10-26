# report.py
import os
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

def generate_pdf(devices, output_path='reports/relatorio.pdf'):
    os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
    c = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    c.setFont('Helvetica-Bold', 14)
    c.drawString(40, height-40, 'Relatório CyberShield — Dispositivos Detectados')
    c.setFont('Helvetica', 10)
    y = height - 70
    headers = ('IP','MAC','HOSTNAME','FABRICANTE','PORTAS','VULNS')
    c.drawString(40, y, f"{headers[0]:<18}{headers[1]:<20}{headers[2]:<25}{headers[3]:<20}{headers[4]:<20}{headers[5]:<20}")
    y -= 20
    for d in devices:
        line = f"{d.get('ip',''):<18}{d.get('mac',''):<20}{(d.get('hostname') or '-')[:24]:<25}{(d.get('vendor') or '-')[:20]:<20}{(d.get('ports') or '-')[:18]:<20}{(d.get('vulns') or '-')[:20]:<20}"
        if y < 60:
            c.showPage()
            y = height - 40
        c.drawString(40, y, line)
        y -= 14
    c.save()
    return output_path
