#ifndef TZSP_H
#define TZSP_H

#include <stdint.h>
#include <sys/types.h>

// Типы тегов TZSP
#define TZSP_TAG_END 0
#define TZSP_TAG_RAW 1

// Типы пакетов TZSP
#define TZSP_TYPE_RX_PACKET 0x01
#define TZSP_TYPE_TX_PACKET 0x02
#define TZSP_TYPE_CONFIG 0x03
#define TZSP_TYPE_KEEPALIVE 0x04
#define TZSP_TYPE_PORT_OPENER 0x05

// Макрос для вычисления размера массива
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

// Структура для заголовка TZSP
#pragma pack(push, 1)
typedef struct {
    uint8_t version; // Должно быть 0x01
    uint8_t type;    // Тип пакета (например, TZSP_TYPE_RX_PACKET)
    uint8_t linktype[2]; // Тип канального уровня (Little Endian)
} tzsp_header_t;
#pragma pack(pop)

// Структура для тега TZSP
#pragma pack(push, 1)
typedef struct {
    uint8_t type; // Тип тега (например, TZSP_TAG_RAW)
    uint8_t length; // Длина данных тега (без учета type и length)
} tzsp_tag_t;
#pragma pack(pop)

// Функция для инкапсуляции пакета в TZSP
// Принимает сырой пакет, его длину, тип (RX/TX), тип канального уровня
// Возвращает указатель на буфер с TZSP-пакетом и его длину.
// Вызывающий должен освободить память.
uint8_t* create_tzsp_packet(const uint8_t* raw_packet, int raw_len, uint8_t packet_type, uint16_t linktype, int* tzsp_len);

#endif // TZSP_H