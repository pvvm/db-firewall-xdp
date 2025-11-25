/* SPDX-License-Identifier: GPL-2.0 */
static const char *__doc__ = "XDP loader and stats program\n"
	" - Allows selecting BPF --progname name to XDP-attach to --dev\n";

#define _GNU_SOURCE /* needed to the the CPU id */

#include <syscall.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>

#include <locale.h>
#include <unistd.h>
#include <time.h>
#include <sched.h> /* needed to the the CPU id */
#include <pthread.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>

#include <net/if.h>
#include <linux/if_link.h> /* depend on kernel-headers installed */
#include <linux/bpf.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/if_packet.h>

#include <arpa/inet.h>  // For htons() and inet_addr()

#include "../common/common_params.h"
#include "../common/common_user_bpf_xdp.h"

// Packet size needs to be divisible by 16 (AES requirement)
//#define PKT_SIZE 1504

// Packet size -68 (header length) is divisible by 16
#define PKT_SIZE 1508

#define SRC_MAC {0xf4,0x52,0x14,0x48,0x88,0x20}

#define DEST_MAC {0xf4,0x52,0x14,0x88,0x84,0xf0}

/*#define SRC_IP_1 10
#define SRC_IP_2 20
#define SRC_IP_3 0
#define SRC_IP_4 8

#define DEST_IP_1 10
#define DEST_IP_2 20
#define DEST_IP_3 0
#define DEST_IP_4 7*/
#define SRC_IP "10.20.0.8"
#define DEST_IP "10.20.0.7"

#define SQL_QUERY "SELECT COUNT(*) AS total_employees FROM employees"

static const char *default_filename = "tc_prog_kern.o";

static const char *default_progname = "encrypt_pkt";

bool stop = false;


struct config cfg = {
		.ifindex   = -1,
		.do_unload = false,
};


struct tdshdr {
	__u8 type;
	__u8 status;
	__u16 length;
	__u16 spid;
	__u8 pkt_id;
	__u8 window;
};

struct tlshdr {
	__u8 content_type;
	__u16 version;
	__u16 length;
};

static const struct option_wrapper long_options[] = {
	{{"help",        no_argument,		NULL, 'h' },
	 "Show help", false},

	{{"dev",         required_argument,	NULL, 'd' },
	 "Operate on device <ifname>", "<ifname>", true},

	{{"skb-mode",    no_argument,		NULL, 'S' },
	 "Install XDP program in SKB (AKA generic) mode"},

	{{"native-mode", no_argument,		NULL, 'N' },
	 "Install XDP program in native mode"},

	{{"auto-mode",   no_argument,		NULL, 'A' },
	 "Auto-detect SKB or native mode"},

	{{"unload",      required_argument,	NULL, 'U' },
	 "Unload XDP program <id> instead of loading", "<id>"},

	{{"unload-all",  no_argument,           NULL,  4  },
	 "Unload all XDP programs on device"},

	{{"quiet",       no_argument,		NULL, 'q' },
	 "Quiet mode (no output)"},

	{{"filename",    required_argument,	NULL,  1  },
	 "Load program from <file>", "<file>"},

	{{"progname",    required_argument,	NULL,  2  },
	 "Load program from function <name> in the ELF file", "<name>"},

	{{0, 0, NULL,  0 }}
};

int find_map_fd(struct bpf_object *bpf_obj, const char *mapname)
{
	struct bpf_map *map;
	int map_fd = -1;

	/* Lesson#3: bpf_object to bpf_map */
	map = bpf_object__find_map_by_name(bpf_obj, mapname);
        if (!map) {
		fprintf(stderr, "ERR: cannot find map by name: %s\n", mapname);
		goto out;
	}

	map_fd = bpf_map__fd(map);
 out:
	return map_fd;
}

static void exit_application(int signal)
{
	stop = true;
	int err;

	cfg.unload_all = true;
	err = do_unload(&cfg);
	if (err) {
		fprintf(stderr, "Couldn't detach XDP program on iface '%s' : (%d)\n",
			cfg.ifname, err);
	}
}

int send_pkt(int ifindex) {
	if (ifindex == 0) return -1;

	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0) {
		printf("Error while creating socket");
		return -1;
	}

	unsigned char buf[PKT_SIZE];
	memset(buf, 0, PKT_SIZE);

	struct ethhdr *eth_h = (struct ethhdr *)buf;
	unsigned char src_mac[6] = SRC_MAC;
	unsigned char dest_mac[6] = DEST_MAC;
	eth_h->h_proto = htons(ETH_P_IP);
	memcpy(eth_h->h_source, src_mac, ETH_ALEN);
	memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
	
	struct iphdr *ip_h = (struct iphdr *)((char *)buf + sizeof(struct ethhdr));
	ip_h->version = 4;
	ip_h->ihl = 5;
	ip_h->tot_len = htons(PKT_SIZE - sizeof(struct ethhdr));
	ip_h->protocol = IPPROTO_TCP;
	//ip_h->saddr = htonl((SRC_IP_1 << 24) | (SRC_IP_2 << 16) | (SRC_IP_3 << 8) | SRC_IP_4);
	//ip_h->daddr = htonl((DEST_IP_1 << 24) | (DEST_IP_2 << 16) | (DEST_IP_3 << 8) | DEST_IP_4);
	ip_h->saddr = inet_addr(SRC_IP);
	ip_h->daddr = inet_addr(DEST_IP);
	ip_h->id = 0;
	ip_h->ttl = 64;
	ip_h->check = 0;
	
	struct tcphdr *tcp_h = (struct tcphdr *)((char *)ip_h + sizeof(struct iphdr));
	tcp_h->source = htons(123);
	tcp_h->dest = htons(456);
	tcp_h->doff = 5;	
	tcp_h->check = 0;

	struct tlshdr *tls_h = (struct tlshdr *)((char *)tcp_h + sizeof(struct tcphdr));
	tls_h->version = 77;

	struct tdshdr *tds_h = (struct tdshdr *)((char *)tls_h + sizeof(struct tlshdr));
	tds_h->window = 12;
	
	unsigned char *payload = (unsigned char *) ((char *)tds_h + sizeof(struct tdshdr));
	memcpy(payload, SQL_QUERY, sizeof(SQL_QUERY));
	printf("%s", payload);
	
	struct sockaddr_ll saddr = {0};
	saddr.sll_family = AF_PACKET;
	saddr.sll_ifindex = ifindex;
	saddr.sll_halen = ETH_ALEN;
	memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
	
	ssize_t nw = sendto(fd, buf, PKT_SIZE, 0, (struct sockaddr*)&saddr, sizeof(saddr));
	if (nw < 0) perror("sendto");
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
    struct bpf_program *tc_prog;
    char errmsg[1024];
    struct bpf_object *obj = NULL;
    struct bpf_program *prog;
    int err;

	/* Global shutdown handler */
	signal(SIGINT, exit_application);
	
	/* Set default BPF-ELF object file and BPF program name */
	strncpy(cfg.filename, default_filename, sizeof(cfg.filename));
	strncpy(cfg.progname,  default_progname,  sizeof(cfg.progname));
	/* Cmdline options can change progname */
	parse_cmdline_args(argc, argv, long_options, &cfg, __doc__);

    /* Required option */
	if (cfg.ifindex == -1) {
		fprintf(stderr, "ERR: required option --dev missing\n");
		usage(argv[0], __doc__, long_options, (argc == 1));
		return EXIT_FAIL_OPTION;
	}

    /* Unload a program by prog_id, or
        * unload all programs on net device
        */
	if (cfg.do_unload || cfg.unload_all) {
		err = do_unload(&cfg);
		if (err) {
			fprintf(stderr, "Couldn't unload TC program %d: %s\n",
				cfg.prog_id, errmsg);
			return err;
		}

		printf("Success: Unloading TC prog name: %s\n", cfg.progname);
		return EXIT_OK;
	}

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    /* Open BPF object file */
    obj = bpf_object__open_file(default_filename, NULL);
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

    union bpf_attr attr = {0};
    attr.test.prog_fd = bpf_program__fd(prog);
    int ret = syscall(__NR_bpf, BPF_PROG_RUN, &attr, sizeof(attr));
    if(ret == -1) {
        printf("Error while calling syscall proprgram\n");
    }


    tc_prog = bpf_object__find_program_by_name(obj, "encrypt_pkt");
	if (!tc_prog)
		return EXIT_FAIL_BPF;

	int prog_fd = bpf_program__fd(tc_prog);

	if (prog_fd < 0) {
		printf("Error: bpf_program__fd failed\n\n");
		return 1;
	} else
		printf("File descriptor: %d\n\n", prog_fd);

	struct bpf_tc_hook hook = {};
	struct bpf_tc_opts opts = {};

	hook.ifindex = if_nametoindex(cfg.ifname);
	if (hook.ifindex == 0) {
		perror("if_nametoindex");
		return 1;
	}
	hook.attach_point = BPF_TC_EGRESS;
	hook.sz = sizeof(struct bpf_tc_hook);
	opts.sz = sizeof(struct bpf_tc_opts);

	err = bpf_tc_hook_create(&hook);
	if (err && err != -EEXIST) {
		fprintf(stderr, "bpf_tc_hook_create failed: %d\n", err);
		return 1;
	}

	opts.prog_fd = prog_fd;
	opts.flags = 0;

	err = bpf_tc_attach(&hook, &opts);
	if (err) {
		fprintf(stderr, "bpf_tc_attach failed: %d\n", err);
		return 1;
	}

	printf("Success: Loaded and attached BPF-object(%s) and used section(%s)\n",
			cfg.filename, cfg.progname);

	/*int sign_array_fd = find_map_fd(obj, "payload_map");
	if (sign_array_fd < 0) {
		printf("Error: failed to find signature_array map fd\n");
	}

	int key = 0;
	char signature[1456] = "olha aqui a assinatura!";
	//bpf_map_lookup_elem(sign_array_fd, &key, &signature);

	if (bpf_map_update_elem(sign_array_fd, &key, signature, BPF_ANY) < 0) {
        printf("Error: bpf_map_update_elem on signature_array");
        return 1;
    }*/

    int i = 0;
    while(i == 0) {
        (void)!scanf("%d", &i);
		send_pkt(if_nametoindex(cfg.ifname));
        //if(scanf("%d", &i) == -1)
        //	printf("something");
    }

cleanup:
    err = bpf_tc_detach(&hook, &opts);
	if (err) {
		printf("bpf_tc_detach failed: %d\n", err);
	}
	bpf_tc_hook_destroy(&hook);
	bpf_object__close(obj);
    return err != 0;
}
