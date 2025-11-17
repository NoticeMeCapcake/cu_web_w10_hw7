#include "interfaces.h"
#include <pcap/pcap.h>
#include <stdio.h>

void list_interfaces() {
    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];

    int status = pcap_findalldevs(&alldevs, errbuf);
    if (status != 0) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        return;
    }

    if (alldevs == NULL) {
        printf("No interfaces found.\n");
    } else {
        printf("Available network interfaces:\n");
        for (pcap_if_t *device = alldevs; device != NULL; device = device->next) {
            printf("Name: %s", device->name);
            if (device->description) {
                printf(" (%s)", device->description);
            }
            printf("\n");
        }
    }

    pcap_freealldevs(alldevs);
}