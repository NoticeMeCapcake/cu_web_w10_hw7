#include "modes.h"
#include "tzsp.h"
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>

// Глобальная переменная для списка клиентов
client_info_t* client_list_head = NULL;

// Вспомогательная функция для отправки TZSP-пакета UDP
static int send_tzsp_udp(int sockfd, const uint8_t* tzsp_data, int tzsp_len, struct sockaddr_in* addr) {
    ssize_t sent = sendto(sockfd, tzsp_data, tzsp_len, 0, (struct sockaddr*)addr, sizeof(*addr));
    if (sent == -1) {
        perror("sendto failed");
        return -1;
    }
    // printf("Sent %zd bytes of TZSP data.\n", sent);
    return 0;
}

// Callback-функция для pcap_loop в Outgoing Mode
static void outgoing_packet_handler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    int* sockfd = (int*)user_data;
    struct sockaddr_in* dst_addr = (struct sockaddr_in*)(user_data + sizeof(int));

    int tzsp_len;
    uint8_t* tzsp_packet = create_tzsp_packet(packet, pkthdr->len, TZSP_TYPE_RX_PACKET, DLT_EN10MB, &tzsp_len);
    if (tzsp_packet) {
        send_tzsp_udp(*sockfd, tzsp_packet, tzsp_len, dst_addr);
        free(tzsp_packet); // Освобождаем буфер TZSP
    }
}

// Callback-функция для pcap_loop в Incoming Mode
static void incoming_packet_handler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    // user_data не используется напрямую, мы получаем данные через глобальную переменную client_list_head
    int tzsp_len;
    uint8_t* tzsp_packet = create_tzsp_packet(packet, pkthdr->len, TZSP_TYPE_RX_PACKET, DLT_EN10MB, &tzsp_len);
    if (!tzsp_packet) return;

    // Создаем сокет для отправки
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket creation for sending failed in incoming mode");
        free(tzsp_packet);
        return;
    }

    // Проходим по списку активных клиентов и отправляем им пакет
    client_info_t* current = client_list_head;
    while (current) {
        struct sockaddr_in client_addr;
        memset(&client_addr, 0, sizeof(client_addr));
        client_addr.sin_family = AF_INET;
        client_addr.sin_addr.s_addr = current->ip;
        client_addr.sin_port = current->port;

        send_tzsp_udp(sock, tzsp_packet, tzsp_len, &client_addr);
        current = current->next;
    }

    close(sock); // Закрываем сокет после отправки всем клиентам
    free(tzsp_packet); // Освобождаем буфер TZSP
}

int run_outgoing_mode(pcap_t* handle, const char* dst_ip_str, int dst_port) {
    printf("Starting Outgoing Mode...\n");
    printf("Destination: %s:%d\n", dst_ip_str, dst_port);

    struct sockaddr_in dst_addr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sin_family = AF_INET;
    dst_addr.sin_port = htons(dst_port);
    if (inet_pton(AF_INET, dst_ip_str, &dst_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid destination IP address: %s\n", dst_ip_str);
        return -1;
    }

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("socket creation failed");
        return -1;
    }

    // Подготовим данные для передачи в callback
    // Это не самый элегантный способ, но простой для демонстрации.
    // В реальном коде можно использовать структуру.
    int* user_data = malloc(sizeof(int) + sizeof(struct sockaddr_in));
    if (!user_data) {
        perror("malloc for user_data");
        close(sockfd);
        return -1;
    }
    memcpy(user_data, &sockfd, sizeof(int));
    memcpy((char*)user_data + sizeof(int), &dst_addr, sizeof(struct sockaddr_in));

    printf("Listening for packets on interface...\n");
    int status = pcap_loop(handle, -1, outgoing_packet_handler, (u_char*)user_data);

    free(user_data);
    close(sockfd);

    if (status == -1) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(handle));
        return -1;
    } else if (status == -2) {
        printf("pcap_loop was interrupted.\n");
    }

    printf("Outgoing Mode finished.\n");
    return 0;
}

int run_incoming_mode(pcap_t* handle, int listen_port, int timeout_sec) {
    printf("Starting Incoming Mode...\n");
    printf("Listening on UDP port: %d\n", listen_port);
    printf("Timeout per client: %d seconds\n", timeout_sec);

    int listen_sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (listen_sockfd < 0) {
        perror("socket creation for listening failed");
        return -1;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY; // Слушаем на всех интерфейсах
    server_addr.sin_port = htons(listen_port);

    if (bind(listen_sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind failed");
        close(listen_sockfd);
        return -1;
    }

    printf("Ready to receive datagrams...\n");

    fd_set read_fds;
    struct timeval timeout;
    char buffer[1024]; // Буфер для получения датаграммы

    while (1) {
        FD_ZERO(&read_fds);
        FD_SET(listen_sockfd, &read_fds);

        // Устанавливаем таймаут для select, чтобы проверять клиентов
        timeout.tv_sec = 1; // Проверяем каждую секунду
        timeout.tv_usec = 0;

        int activity = select(listen_sockfd + 1, &read_fds, NULL, NULL, &timeout);

        if (activity < 0 && errno != EINTR) {
            perror("select error");
            break;
        }

        if (FD_ISSET(listen_sockfd, &read_fds)) {
            struct sockaddr_in client_addr;
            socklen_t client_len = sizeof(client_addr);
            ssize_t bytes_received = recvfrom(listen_sockfd, buffer, sizeof(buffer) - 1, 0,
                                              (struct sockaddr*)&client_addr, &client_len);
            if (bytes_received < 0) {
                perror("recvfrom failed");
                continue;
            }
            buffer[bytes_received] = '\0'; // Добавляем терминатор для безопасности, если нужно
            printf("Received datagram from %s:%d\n", inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

            // --- Обновление/создание записи клиента ---
            time_t now = time(NULL);
            client_info_t* current = client_list_head;
            client_info_t* target_client = NULL;

            // Проверяем, есть ли клиент уже в списке
            while (current) {
                if (current->ip == client_addr.sin_addr.s_addr && current->port == client_addr.sin_port) {
                    target_client = current;
                    break;
                }
                current = current->next;
            }

            if (target_client) {
                // Клиент найден, обновляем время
                target_client->last_seen = now;
                printf("Updated existing client %s:%d\n", inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
            } else {
                // Клиент новый, создаем запись
                client_info_t* new_client = malloc(sizeof(client_info_t));
                if (new_client) {
                    new_client->ip = client_addr.sin_addr.s_addr;
                    new_client->port = client_addr.sin_port;
                    new_client->last_seen = now;
                    new_client->next = client_list_head; // Добавляем в начало списка
                    client_list_head = new_client;
                    printf("Added new client %s:%d\n", inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
                } else {
                    perror("malloc for new client failed");
                }
            }
        }

        // --- Проверка таймаутов клиентов ---
        now = time(NULL);
        client_info_t* prev = NULL;
        current = client_list_head;

        while (current) {
            if (now - current->last_seen > timeout_sec) {
                client_info_t* to_remove = current;
                if (prev) {
                    prev->next = current->next;
                } else {
                    client_list_head = current->next; // Удаляем голову
                }
                current = current->next; // Переходим к следующему перед удалением
                printf("Removed timed-out client %s:%d\n", inet_ntoa(*(struct in_addr*)&to_remove->ip), ntohs(to_remove->port));
                free(to_remove);
            } else {
                prev = current;
                current = current->next;
            }
        }

        // Если есть активные клиенты, запускаем захват пакетов
        if (client_list_head) {
            printf("Active clients present, capturing and streaming...\n");
            // Используем pcap_dispatch, чтобы захватить пакеты на короткое время и вернуться к select
            int packets_processed = pcap_dispatch(handle, 10, incoming_packet_handler, NULL); // Обработать до 10 пакетов
            if (packets_processed < 0) {
                 fprintf(stderr, "pcap_dispatch failed: %s\n", pcap_geterr(handle));
                 break; // Прерываем основной цикл при ошибке
            }
        } else {
            // printf("No active clients, waiting for new datagrams...\n");
            usleep(100000); // Спим 100ms, если нет клиентов, чтобы не грузить CPU
        }
    }

    // Очистка списка клиентов
    while (client_list_head) {
        client_info_t* temp = client_list_head;
        client_list_head = client_list_head->next;
        free(temp);
    }

    close(listen_sockfd);
    printf("Incoming Mode finished.\n");
    return 0;
}