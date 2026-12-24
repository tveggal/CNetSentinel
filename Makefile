CC ?= cc

CPPFLAGS += -Isrc
CFLAGS ?= -O2
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic \
          -Wconversion -Wshadow

TARGET = build/cnet_sentinel

.PHONY: all clean test demo

all: $(TARGET)

$(TARGET): src/cnet_sentinel.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

clean:
	rm -rf build output/*.jsonl

test: $(TARGET)
	python3 tests/test_offline.py
	python3 tests/test_edge_cases.py

demo: $(TARGET)
	mkdir -p output
	$(TARGET) --read samples/demo.pcap \
	    --output output/flows.jsonl \
	    --port-scan-threshold 5 \
	    --rate-threshold 5 \
	    --byte-threshold 100000
	cat output/flows.jsonl
