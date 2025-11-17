#include "tzsp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint8_t* create_tzsp_packet(const uint8_t* raw_packet, int raw_len, uint8_t packet_type, uint16_t linktype, int* tzsp_len) {
    if (!raw_packet || raw_len <= 0 || !tzsp_len) {
        return NULL;
    }

    // Размер заголовков TZSP (основной заголовок + тег RAW + тег END)
    size_t header_size = sizeof(tzsp_header_t) + sizeof(tzsp_tag_t) + sizeof(tzsp_tag_t);
    size_t payload_size = raw_len; // Данные пакета
    size_t total_size = header_size + payload_size;

    uint8_t* buffer = malloc(total_size);
    if (!buffer) {
        perror("malloc for TZSP packet");
        return NULL;
    }

    // Заполняем основной заголовок TZSP
    tzsp_header_t* header = (tzsp_header_t*)buffer;
    header->version = 0x01; // Версия TZSP
    header->type = packet_type; // RX или TX
    header->linktype[0] = (linktype >> 0) & 0xFF; // Little Endian
    header->linktype[1] = (linktype >> 8) & 0xFF;

    // Заполняем тег с типом данных (RAW)
    tzsp_tag_t* tag = (tzsp_tag_t*)(buffer + sizeof(tzsp_header_t));
    tag->type = TZSP_TAG_RAW;
    tag->length = (uint8_t)raw_len; // Предполагаем, что длина < 256 байт

    // Копируем сами данные пакета
    memcpy(buffer + sizeof(tzsp_header_t) + sizeof(tzsp_tag_t), raw_packet, raw_len);

    // Добавляем тег END
    tzsp_tag_t* end_tag = (tzsp_tag_t*)(buffer + sizeof(tzsp_header_t) + sizeof(tzsp_tag_t) + raw_len);
    end_tag->type = TZSP_TAG_END;
    end_tag->length = 0; // Длина 0 для END

    *tzsp_len = total_size;
    return buffer;
}