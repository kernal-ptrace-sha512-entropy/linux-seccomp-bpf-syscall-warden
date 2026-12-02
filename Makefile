CC := gcc
CFLAGS := -O2 -Wall -Wextra -std=c11 -D_GNU_SOURCE
all:
	$(CC) $(CFLAGS) seccomp_warden.c -o seccomp_warden
clean:
	rm -f seccomp_warden
