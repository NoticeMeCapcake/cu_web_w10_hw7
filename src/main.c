#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap/pcap.h>
#include <getopt.h>
#include "interfaces.h"
#include "modes.h" // Включает и pcap.h

// Функция для вывода справки
void print_usage(const char* prog_name) {
    printf("Usage: %s [OPTIONS]\n", prog_name);
    printf("Options:\n");
    printf("  -h, --help                 Print this help message.\n");
    printf("  -i, --interface <name>     Interface to capture packets from.\n");
    printf("  -f, --filter <bpf_filter>  BPF filter string for pcap (optional).\n");
    printf("  -o, --outgoing <ip:port>   Run in Outgoing mode, send to IP:PORT.\n");
    printf("  -I, --incoming <port>      Run in Incoming mode, listen on PORT.\n");
    printf("  -t, --timeout <seconds>    Timeout for Incoming mode clients (default: 60).\n");
    printf("  -l, --list-interfaces      List available network interfaces and exit.\n");
    printf("\nExample:\n");
    printf("  %s -i eth0 -f \"tcp port 80\" -o 192.168.1.100:1234\n", prog_name);
    printf("  %s -i eth0 -I 1234 -t 120\n", prog_name);
}

int main(int argc, char* argv[]) {
    char* interface = NULL;
    char* filter = NULL;
    char* outgoing_dst = NULL;
    int incoming_port = -1;
    int timeout = 60; // по умолчанию 60 секунд
    int list_interfaces_flag = 0;

    // Опции командной строки
    const struct option long_options[] = {
        {"help", no_argument, 0, 'h'},
        {"interface", required_argument, 0, 'i'},
        {"filter", required_argument, 0, 'f'},
        {"outgoing", required_argument, 0, 'o'},
        {"incoming", required_argument, 0, 'I'},
        {"timeout", required_argument, 0, 't'},
        {"list-interfaces", no_argument, 0, 'l'},
        {0, 0, 0, 0} // Конец массива
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "hi:f:o:I:t:l", long_options, NULL)) != -1) {
        switch (opt) {
            case 'h':
                print_usage(argv[0]);
                exit(EXIT_SUCCESS);
            case 'i':
                interface = optarg;
                break;
            case 'f':
                filter = optarg;
                break;
            case 'o':
                outgoing_dst = optarg;
                break;
            case 'I':
                incoming_port = atoi(optarg);
                if (incoming_port <= 0) {
                    fprintf(stderr, "Error: Invalid port number for incoming mode: %s\n", optarg);
                    exit(EXIT_FAILURE);
                }
                break;
            case 't':
                timeout = atoi(optarg);
                if (timeout <= 0) {
                    fprintf(stderr, "Error: Invalid timeout value: %s\n", optarg);
                    exit(EXIT_FAILURE);
                }
                break;
            case 'l':
                list_interfaces_flag = 1;
                break;
            default:
                print_usage(argv[0]);
                exit(EXIT_FAILURE);
        }
    }

    // Проверка аргументов
    if (list_interfaces_flag) {
        list_interfaces();
        exit(EXIT_SUCCESS);
    }

    if (!interface) {
        fprintf(stderr, "Error: Interface name (-i) is required.\n");
        print_usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    if (outgoing_dst && incoming_port != -1) {
        fprintf(stderr, "Error: Cannot specify both outgoing (-o) and incoming (-I) modes.\n");
        print_usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    if (!outgoing_dst && incoming_port == -1) {
        fprintf(stderr, "Error: Must specify either outgoing (-o) or incoming (-I) mode.\n");
        print_usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    if (outgoing_dst) {
        // Парсинг IP:PORT для Outgoing mode
        char* ip_str = strtok(outgoing_dst, ":");
        char* port_str = strtok(NULL, ":");
        if (!ip_str || !port_str) {
            fprintf(stderr, "Error: Invalid destination format for outgoing mode. Expected IP:PORT.\n");
            exit(EXIT_FAILURE);
        }
        int outgoing_port = atoi(port_str);
        if (outgoing_port <= 0) {
            fprintf(stderr, "Error: Invalid port number for outgoing mode: %s\n", port_str);
            exit(EXIT_FAILURE);
        }

        printf("Config: Interface=%s, Filter=%s, Mode=Outgoing, Destination=%s:%d\n",
               interface, filter ? filter : "none", ip_str, outgoing_port);
    } else { // incoming_port != -1
         printf("Config: Interface=%s, Filter=%s, Mode=Incoming, ListenPort=%d, Timeout=%d\n",
               interface, filter ? filter : "none", incoming_port, timeout);
    }

    // --- Инициализация libpcap ---
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(interface, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Error opening device %s: %s\n", interface, errbuf);
        exit(EXIT_FAILURE);
    }

    // --- Применение фильтра ---
    if (filter) {
        struct bpf_program fp;
        if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "Error compiling filter '%s': %s\n", filter, pcap_geterr(handle));
            pcap_close(handle);
            exit(EXIT_FAILURE);
        }

        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Error setting filter '%s': %s\n", filter, pcap_geterr(handle));
            pcap_freecode(&fp);
            pcap_close(handle);
            exit(EXIT_FAILURE);
        }
        pcap_freecode(&fp); // Освобождаем скомпилированный фильтр
    }

    int result = 0;
    if (outgoing_dst) {
        char* ip_str = strtok(strdup(outgoing_dst), ":"); // strtok модифицирует строку, поэтому копируем
        char* port_str = strtok(NULL, ":");
        int outgoing_port = atoi(port_str);
        result = run_outgoing_mode(handle, ip_str, outgoing_port);
        free(ip_str); // Освобождаем копию строки
    } else {
        result = run_incoming_mode(handle, incoming_port, timeout);
    }

    pcap_close(handle);
    return result;
}