CXX ?= g++
CXXFLAGS ?= -Wall -Wextra -O3 -std=c++20
SRC = src/pro_kode.cpp
BIN = bin/pro_kode

all: $(BIN)

$(BIN): $(SRC)
	@mkdir -p bin
	$(CXX) $(CXXFLAGS) $(SRC) -o $(BIN)

test: $(BIN)
	./$(BIN)

clean:
	rm -rf bin/pro_kode bin/pro_kode.exe

.PHONY: all test clean
