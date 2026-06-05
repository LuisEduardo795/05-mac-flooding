# 05-mac-flooding
Ataque MAC Flooding


## Objetivo del Laboratorio
Demostrar cómo un atacante puede saturar la tabla CAM (Content
Addressable Memory) del switch enviando miles de tramas Ethernet
con MACs falsas únicas, forzando al switch a operar en modo
FAIL-OPEN (reenvío a todos los puertos como un hub), permitiendo
capturar pasivamente el tráfico de toda la red.

---

## Objetivo del Script
Generar y enviar masivamente tramas Ethernet con MACs de origen
falsas y únicas para agotar la tabla CAM del switch víctima,
degradando su funcionamiento a nivel de hub.

### Parámetros

| Parámetro | Descripción | Default |
|-----------|-------------|---------|
| `-i` | Interfaz de red (ej: eth0) | Obligatorio |
| `-c` | Tramas totales (0=infinito) | 0 |
| `-d` | Delay entre ráfagas | 0 |
| `-t` | Número de hilos | 4 |
| `-b` | Tamaño de ráfaga por ciclo | 50 |
| `--capture` | Capturar tráfico tras saturar CAM | False |
| `--capture-file` | Archivo PCAP de captura | cam_overflow.pcap |
| `-v` | Modo verbose | False |

### Requisitos
- Sistema operativo: Kali Linux / Ubuntu
- Python 3.8+
- Scapy: `pip3 install scapy`
- Privilegios root


## Topologia de red
<img width="499" height="341" alt="image" src="https://github.com/user-attachments/assets/1d265911-f48b-4bb0-9fe9-6cfd50e5361b" />

| Dispositivo | Interfaz | IP |
|---|---|---|
| Ubuntu-Atacante | ens3 | 192.168.67.50/24 |
| SW-Core | e0/0 - e0/1 | — |
| Linux-Victima | ens3 | DHCP (víctima) |


---

## Funcionamiento del Script

1. Genera MACs únicas con OUIs reales de fabricantes conocidos
2. Construye tramas Ethernet mínimas válidas (46 bytes payload)
3. Múltiples hilos envían ráfagas de tramas en paralelo
4. El switch aprende cada MAC como un dispositivo nuevo
5. La tabla CAM se llena (Cisco 2960 ≈ 8,192 entradas)
6. El switch entra en modo FAIL-OPEN y reenvía a todos los puertos
7. El atacante captura el tráfico en modo promiscuo


---

## Uso

```bash
# Ataque básico con 4 hilos
sudo python3 mac_flooding.py -i eth0

# Con 8 hilos y ráfagas de 100
sudo python3 mac_flooding.py -i eth0 -t 8 -b 100

# Con captura de tráfico
sudo python3 mac_flooding.py -i eth0 --capture --capture-file captura.pcap

# Verificar en el switch
# show mac address-table count
```

### Verificar el ataque desde el switch
```cisco
show mac address-table count
! Debe mostrar la tabla al 100% de capacidad

show mac address-table
! Muestra miles de entradas falsas
```

## Contramedidas

### En el switch Cisco
```cisco
! Port Security — limita MACs aprendidas por puerto
interface range FastEthernet0/1-24
 switchport mode access
 switchport port-security
 switchport port-security maximum 3
 switchport port-security violation shutdown
 switchport port-security mac-address sticky
!
! Ver estado de port security
show port-security
show port-security interface FastEthernet0/1
show port-security address
```

### Verificación de la contramedida
```cisco
show port-security
show port-security address
show mac address-table count
```
## Video demostrativo
https://youtu.be/kUB_4iYZ1Zw
---
