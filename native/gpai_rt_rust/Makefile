RUSTC ?= rustc
RUSTFLAGS ?= --edition 2021 --crate-type cdylib -C opt-level=3 -D warnings

TARGET := libgpai_rt_rust.so

all: $(TARGET)

$(TARGET): src/lib.rs src/zmp.rs src/quad3d.rs src/swarm.rs src/auv.rs src/surgical.rs src/rpo.rs
	$(RUSTC) $(RUSTFLAGS) src/lib.rs -o $@

clean:
	rm -f $(TARGET)

.PHONY: all clean
