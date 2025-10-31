// loader_and_trigger.c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#include <bpf/libbpf.h>

int main(void)
{
    const char *obj_file = "xdp_prog_kern.o";
    struct bpf_object *obj = NULL;
    struct bpf_program *prog;
    struct bpf_link *link = NULL;
    int err;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    /* Open BPF object file */
    obj = bpf_object__open_file(obj_file, NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "failed to open BPF object file: %s\n",
                strerror(-libbpf_get_error(obj)));
        return 1;
    }

    /* Load it into the kernel (verifier runs here) */
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "bpf_object__load failed: %s\n", strerror(-err));
        goto cleanup;
    }

    /* Find our program by section name */
    prog = bpf_object__find_program_by_name(obj,
                "handle_openat");
    if (!prog) {
        fprintf(stderr, "could not find program in object\n");
        goto cleanup;
    }

    /* Attach it to the tracepoint */
    link = bpf_program__attach_tracepoint(prog,
                "syscalls", "sys_enter_openat");
    if (libbpf_get_error(link)) {
        fprintf(stderr, "attach_tracepoint failed: %s\n",
                strerror(-libbpf_get_error(link)));
        link = NULL;
        goto cleanup;
    }

    printf("eBPF program loaded and attached.\n");

    /* Trigger the syscall: open() → openat(2) */
    const char *path = "/tmp/ebpf_trigger_file";
    int fd = open(path, O_CREAT | O_RDONLY, 0644);
    if (fd < 0)
        fprintf(stderr, "open(%s) failed: %s\n", path, strerror(errno));
    else {
        printf("Called open(%s) => fd=%d\n", path, fd);
        close(fd);
    }

    printf("Sleeping 1s so you can check trace_pipe output...\n");
    sleep(1);

cleanup:
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return err != 0;
}
