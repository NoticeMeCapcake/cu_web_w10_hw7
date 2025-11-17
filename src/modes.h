#ifndef MODES_H
#define MODES_H

#include <pcap/pcap.h>
#include <stdint.h>
#include <time.h>

// Структура для хранения информации о клиенте (для Incoming Mode)
typedef struct client_info {
    uint32_t ip; // IP-адрес клиента (в сетевом порядке байт)
    uint16_t port; // Порт клиента (в сетевом порядке байт)
    time_t last_seen; // Время последнего запроса
    struct client_info* next; // Следующий клиент в списке
} client_info_t;

// Функция для запуска режима Outgoing
int run_outgoing_mode(pcap_t* handle, const char* dst_ip_str, int dst_port);

// Функция для запуска режима Incoming
int run_incoming_mode(pcap_t* handle, int listen_port, int timeout_sec);

// Глобальная переменная для списка клиентов (требуется для Incoming Mode)
extern client_info_t* client_list_head;

#endif // MODES_H