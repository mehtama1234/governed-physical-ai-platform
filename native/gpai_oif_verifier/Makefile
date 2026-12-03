.PHONY: all clean

all: gpai-oif-verify

gpai-oif-verify: main.go diff_policy.go go.mod
	go build -o gpai-oif-verify .

clean:
	rm -f gpai-oif-verify
