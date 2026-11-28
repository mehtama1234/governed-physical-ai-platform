CC ?= gcc
CFLAGS ?= -O3 -std=c99 -Wall -Wextra -Werror -fPIC
LDFLAGS ?= -shared -lm

TARGET := libgpai_rt.so

all: $(TARGET)

$(TARGET): gpai_rt.c gpai_rt.h
	$(CC) $(CFLAGS) -o $@ gpai_rt.c $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
