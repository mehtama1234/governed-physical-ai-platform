CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c99
LDFLAGS ?= -lm

TARGET := gpai-rt-edge
HIL_LIB := libgpai_rt_hil.so

all: $(TARGET) $(HIL_LIB)

$(TARGET): gpai_rt_edge.c
	$(CC) $(CFLAGS) -o $@ gpai_rt_edge.c $(LDFLAGS)

$(HIL_LIB): gpai_rt_hil.c gpai_rt_hil.h
	$(CC) $(CFLAGS) -fPIC -shared -o $@ gpai_rt_hil.c $(LDFLAGS)

clean:
	rm -f $(TARGET) $(HIL_LIB)

.PHONY: all clean
