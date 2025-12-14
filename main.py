import socket
import threading
import datetime
import json
import os

class SSHHoneypot:
    def __init__(self, host='10.0.2.15', port=2222, log_file='honeypot.log'):
        self.host = host
        self.port = port
        self.log_file = log_file
        self.banner = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
        
    def log_event(self, event_type, data):
        timestamp = datetime.datetime.now().isoformat()
        log_entry = {
            'timestamp': timestamp,
            'event_type': event_type,
            'data': data
        }
        
        with open(self.log_file, 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        print(f"[{timestamp}] {event_type}: {data}")
    
    def handle_client(self, client_socket, address):
        try:
            self.log_event('CONNECTION', {
                'ip': address[0],
                'port': address[1]
            })
            
            # Отправляем SSH баннер
            client_socket.send(self.banner)
            
            # Получаем баннер клиента
            client_banner = client_socket.recv(1024)
            if client_banner:
                self.log_event('CLIENT_BANNER', {
                    'ip': address[0],
                    'banner': client_banner.decode('utf-8', errors='ignore').strip()
                })
            
            # Имитируем обмен ключами
            data = client_socket.recv(4096)
            if data:
                self.log_event('KEY_EXCHANGE', {
                    'ip': address[0],
                    'data_length': len(data)
                })
            
        except Exception as e:
            self.log_event('ERROR', {
                'ip': address[0],
                'error': str(e)
            })
        finally:
            self.log_event('DISCONNECTION', {'ip': address[0]})
            client_socket.close()
    
    def start(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            server.bind((self.host, self.port))
            server.listen(5)
            print(f"[*] SSH Honeypot запущен на {self.host}:{self.port}")
            print(f"[*] Логи сохраняются в {self.log_file}")
            
            while True:
                client, address = server.accept()
                client_handler = threading.Thread(
                    target=self.handle_client,
                    args=(client, address)
                )
                client_handler.start()
                
        except KeyboardInterrupt:
            print("\n[*] Остановка honeypot...")
        finally:
            server.close()

if __name__ == "__main__":
    honeypot = SSHHoneypot(host='10.0.2.15', port=2222)
    honeypot.start()
