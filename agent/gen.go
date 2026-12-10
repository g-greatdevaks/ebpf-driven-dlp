package main

// The kernel program is built thrice, once per table layout (see SetLayout).

//go:generate go tool bpf2go -tags linux dlp dlp.c
//go:generate go tool bpf2go -tags linux -cflags "-DLARGE_TABLES" dlpLarge dlp.c
//go:generate go tool bpf2go -tags linux -cflags "-DKERNEL_TLS" dlpTls dlp.c
