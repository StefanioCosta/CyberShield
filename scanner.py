import scapy.all as scapy
import socket
import database

def obter_nome_host(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return ""

def obter_fabricante(mac, oui_map=None):
    if oui_map:
        prefix = ":".join(mac.upper().split(":")[:3])
        return oui_map.get(prefix, "Desconhecido")
    return "Desconhecido"

def escanear_rede(ip_range, timeout=2, oui_map=None):
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request
    answered = scapy.srp(packet, timeout=timeout, verbose=False)[0]
    dispositivos = []
    for snd, rcv in answered:
        ip = rcv.psrc
        mac = rcv.hwsrc
        hostname = obter_nome_host(ip)
        manufacturer = obter_fabricante(mac, oui_map)
        dispositivos.append({"ip": ip, "mac": mac, "hostname": hostname, "manufacturer": manufacturer})
    return dispositivos

def registrar_varredura(ip_range, oui_map=None):
    database.init_db()
    dispositivos = escanear_rede(ip_range, timeout=2, oui_map=oui_map)
    total = len(dispositivos)
    novos = 0
    existing = {row[2] for row in database.get_devices()}
    for d in dispositivos:
        ip = d['ip']; mac = d['mac']; host = d.get('hostname') or ''; manuf = d.get('manufacturer') or ''
        if mac not in existing:
            novos += 1
            database.log_alert('Novo Dispositivo', f'Novo dispositivo detectado: {ip} ({mac})')
        database.register_device(ip, mac, host, manuf)
    database.log_scan(total_devices=total, suspicious=novos)
    return {'total': total, 'new': novos, 'devices': dispositivos}

if __name__ == '__main__':
    database.init_db()
    print(registrar_varredura('192.168.1.0/24'))
