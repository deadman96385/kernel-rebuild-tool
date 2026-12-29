/* Synthetic retry loop to exercise sharing of a call's return value. */
extern unsigned emit(void *sink, volatile unsigned *position);
extern unsigned estimate(void *sink, unsigned *size);
unsigned serialise(void *sink, unsigned capacity) {
    volatile unsigned position = 0;
    unsigned required = 0, old, status;
    status = estimate(sink, &required);
    if (status)
        return status;
    if (required > capacity)
        return 5;
    if (!required)
        return 0;
    do {
        old = position;
        status = emit(sink, &position);
    } while (status == 5 && old != position);
    return status;
}
