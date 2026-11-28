// Fixed-size ring buffer shared by the audio and network threads.
//
// The buffer never allocates after construction; push() and pop() are
// wait-free for one producer and one consumer.

#ifndef SHOP_RING_BUFFER_H
#define SHOP_RING_BUFFER_H

#include <stddef.h>
#include <stdint.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-align"

typedef struct ring_buffer {
    uint8_t *data;
    size_t capacity;  // NOLINT(readability-identifier-naming): matches the C API
    size_t head;
    size_t tail;
} ring_buffer;

/* Returns the number of bytes that can be read without blocking. */
static inline size_t ring_buffer_size(const ring_buffer *rb) {
    return (rb->head + rb->capacity - rb->tail) % rb->capacity;
}

#pragma GCC diagnostic pop

#endif  // SHOP_RING_BUFFER_H
