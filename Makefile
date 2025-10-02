# Compiler to use
CC = gcc

# Compiler flags:
# -Wall enables all common warnings (good practice)
# -g adds debugging information to the executable
CFLAGS = -Wall -g

# Linker flags:
# -lpcap is essential to link the libpcap library for packet sniffing
LDLIBS = -lpcap

# The name of the final executable file
TARGET = cshark

# The source files
SOURCES = cshark.c

# The header files (dependencies)
HEADERS = headers.h

# The default rule that runs when you just type "make"
all: $(TARGET)

# The rule to build the target executable
$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LDLIBS)

# A rule to clean up the directory by removing the executable and log files
clean:
	rm -f $(TARGET) output.log *.o

# Tells make that "all" and "clean" are not files
.PHONY: all clean


    
