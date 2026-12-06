CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c99
LDFLAGS ?= -lm

TARGET := gpai-rt-edge

all: $(TARGET)

$(TARGET): gpai_rt_edge.c
	$(CC) $(CFLAGS) -o $@ gpai_rt_edge.c $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
