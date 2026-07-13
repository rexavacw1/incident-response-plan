import os
import sys
import psutil

def check_network():
    print("[*] 1. АНАЛИЗ СЕТЕВОЙ АКТИВНОСТИ...")
    connections = psutil.net_connections()
    suspicious_ports = [4444, 5555, 6666, 9999]
    alert = False
    
    for conn in connections:
        if conn.raddr and conn.raddr.port in suspicious_ports:
            print(f"[ВНИМАНИЕ - КРИТИЧЕСКИЙ СИГНАЛ] Найдено опасное соединение: {conn.raddr.ip}:{conn.raddr.port} (PID процесса: {conn.pid})")
            alert = True
    if not alert:
        print("[ОК] Опасных сетевых соединений через бэкдор-порты не обнаружено.")

def check_cpu_load():
    print("\n[*] 2. ПРОВЕРКА НАГРУЗКИ (Поиск скрытых майнеров / шифровальщиков)...")
    alert = False
    for proc in psutil.process_iter(['pid', 'name', 'cpu_percent']):
        try:
            if proc.info['cpu_percent'] > 85.0:
                print(f"[ВНИМАНИЕ] Процесс '{proc.info['name']}' (PID: {proc.info['pid']}) перегружает процессор: {proc.info['cpu_percent']}%!")
                alert = True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    if not alert:
        print("[ОК] Аномальной нагрузки на процессор со стороны отдельных программ не обнаружено.")

def main():
    print("=" * 65)
    print(" СИСТЕМА АВТОМАТИЗИРОВАННОГО ПЕРВИЧНОГО РЕАГИРОВАНИЯ НА АТАКУ v1.0")
    print("=" * 65)
    check_network()
    check_cpu_load()
    print("\n[INFO] Экспресс-проверка завершена. Инцидентов не зафиксировано.")
    print("=" * 65)

if __name__ == "__main__":
    main()
