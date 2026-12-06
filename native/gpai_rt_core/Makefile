CC ?= gcc
CFLAGS ?= -O3 -std=c99 -Wall -Wextra -Werror -fPIC
LDFLAGS ?= -shared -lm

TARGET := libgpai_rt.so

all: $(TARGET)

$(TARGET): gpai_rt.c gpai_rt.h gpai_rt_zmp.c gpai_rt_zmp.h gpai_rt_quad3d.c gpai_rt_quad3d.h gpai_rt_swarm.c gpai_rt_swarm.h gpai_rt_auv.c gpai_rt_auv.h gpai_rt_surgical.c gpai_rt_surgical.h gpai_rt_rpo.c gpai_rt_rpo.h
	$(CC) $(CFLAGS) -o $@ gpai_rt.c gpai_rt_zmp.c gpai_rt_quad3d.c gpai_rt_swarm.c gpai_rt_auv.c gpai_rt_surgical.c gpai_rt_rpo.c $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
