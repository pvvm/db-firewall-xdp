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

#include <mysql/mysql.h>

#include "../common/common_params.h"
#include "../common/common_user_bpf_xdp.h"

// Packet size -68 (header length) is divisible by 16
#define PKT_SIZE 1508

#define SRC_MAC {0x9c,0xdc,0x71,0x49,0xb8,0xc1}
#define DEST_MAC {0x9c,0xdc,0x71,0x5d,0x41,0x01}

#define SRC_IP "192.168.6.2"
#define DEST_IP "192.168.6.1"

static const char *default_filename = "xdp_prog_kern.o";

static const char *default_progname = "decrypt_pkt";

struct bpf_object *obj = NULL;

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

MYSQL * start_sql_server() {
	MYSQL *conn = mysql_init(NULL);
	if(!conn) {
		printf("Error while initializing MySQL\n");
		return NULL;
	}
	if (!mysql_real_connect(conn, "localhost", "root", "", "employees", 0, NULL, 0)) {
        printf("Error connecting to employees DB\n");
        return NULL;
    }
	
	return conn;
}

int send_pkt(int socket_fd, char *response, struct sockaddr_ll send_addr, struct tcphdr *recvd_tcp_h) {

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
	ip_h->saddr = inet_addr(SRC_IP);
	ip_h->daddr = inet_addr(DEST_IP);
	ip_h->id = 0;
	ip_h->ttl = 64;
	ip_h->check = 0;
	
	struct tcphdr *tcp_h = (struct tcphdr *)((char *)ip_h + sizeof(struct iphdr));
	tcp_h->source = htons(456);
	tcp_h->dest = htons(123);
	tcp_h->doff = 5;	
	tcp_h->check = 0;
	tcp_h->seq = recvd_tcp_h->seq;
	tcp_h->urg = recvd_tcp_h->urg;

	struct tlshdr *tls_h = (struct tlshdr *)((char *)tcp_h + sizeof(struct tcphdr));
	tls_h->version = 77;

	struct tdshdr *tds_h = (struct tdshdr *)((char *)tls_h + sizeof(struct tlshdr));
	tds_h->window = 12;
	
	unsigned char *payload = (unsigned char *) ((char *)tds_h + sizeof(struct tdshdr));
	memcpy(payload, response, strlen(response));
	//printf("%s", payload);
	
	ssize_t nw = sendto(socket_fd, buf, PKT_SIZE, 0, (struct sockaddr*)&send_addr, sizeof(send_addr));
	if (nw < 0) {
		printf("Error while executing sendto\n");
	}
	return 0;
}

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
	int err;

	cfg.unload_all = true;
	err = do_unload(&cfg);
	if (err) {
		fprintf(stderr, "Couldn't detach XDP program on iface '%s' : (%d)\n",
			cfg.ifname, err);
	}
	bpf_object__close(obj);
	exit(1);
}

int main(int argc, char **argv)
{
    struct xdp_program *xdp_prog;
    char errmsg[1024];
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
			libxdp_strerror(err, errmsg, sizeof(errmsg));
			fprintf(stderr, "Couldn't unload XDP program %d: %s\n",
				cfg.prog_id, errmsg);
			return err;
		}

		printf("Success: Unloading XDP prog name: %s\n", cfg.progname);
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

    xdp_prog = load_bpf_and_xdp_attach(&cfg);
	if (!xdp_prog)
		return EXIT_FAIL_BPF;

    if (verbose) {
        printf("Success: Loaded BPF-object(%s) and used section(%s)\n",
                cfg.filename, cfg.progname);
        printf(" - XDP prog id:%d attached on device:%s(ifindex:%d)\n",
                xdp_program__id(xdp_prog), cfg.ifname, cfg.ifindex);
    }


	int prog_fd = xdp_program__fd(xdp_prog);

	if (prog_fd < 0)
		printf("Error: xdp_program__fd failed\n\n");
	else
		printf("File descriptor: %d\n\n", xdp_program__fd(xdp_prog));
	
	int sign_array_fd = find_map_fd(xdp_program__bpf_obj(xdp_prog), "signature_array");
	if (sign_array_fd < 0) {
		printf("Error: failed to find signature_array map fd\n");
	}

	int key = 0;
	char signature[1400] = "olha aqui a assinatura!";
	//bpf_map_lookup_elem(sign_array_fd, &key, &signature);

	if (bpf_map_update_elem(sign_array_fd, &key, signature, BPF_ANY) < 0) {
        printf("Error: bpf_map_update_elem on signature_array");
        return 1;
    }


	int sign_array_fd_test = find_map_fd(xdp_program__bpf_obj(xdp_prog), "signature_array_test");
	if (sign_array_fd_test < 0) {
		printf("Error: failed to find signature_array map fd\n");
	}

	int signature_test = 123;
	char key_test[1400] = "olha aqui a assinatura!";

	if (bpf_map_update_elem(sign_array_fd_test, key_test, &signature_test, BPF_ANY) < 0) {
        printf("Error: bpf_map_update_elem on signature_array");
        return 1;
    }

	MYSQL *conn = start_sql_server();
	if(!conn) {
		printf("Error while configuring MySQL server\n");
		goto unload;
	}

	/*int sql_server_fd = socket(AF_INET, SOCK_STREAM, 0);
	if(sql_server_fd < 0) {
		printf("Error while creating SQL socket\n");
		goto unload;
	}

	struct sockaddr_in address;
	address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(1234);

	if (bind(sql_server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
		printf("Error while binding to SQL server socket\n");
		goto unload;
	}
	if (listen(sql_server_fd, 3) < 0) {
		printf("Error while listening on SQL server socket\n");
		goto unload;
	}*/

	int sql_server_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if(sql_server_fd < 0) {
		printf("Error while creating socket for SQL\n");
		goto unload;
	}

	/*struct ifreq ifr = {};
    strncpy(ifr.ifr_name, "enp130s0", IFNAMSIZ);
    if (ioctl(sql_server_fd, SIOCGIFINDEX, &ifr) < 0) {
        printf("Error while setting config");
        goto unload;
    }*/

	struct sockaddr_ll addr = {};
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(cfg.ifname);
    addr.sll_protocol = htons(ETH_P_ALL);

	if (bind(sql_server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        printf("Error while binding socket");
        goto unload;
    }
	printf("Listening...\n");

    /*int i = 0;
    while(i == 0) {
        (void)!scanf("%d", &i);
        //if(scanf("%d", &i) == -1)
        //	printf("something");
    }*/

	int offset = sizeof(struct tdshdr) + sizeof(struct tlshdr) +
		sizeof(struct tcphdr) + sizeof(struct iphdr) + sizeof(struct ethhdr);
	int tcp_offset = sizeof(struct iphdr) + sizeof(struct ethhdr);

	unsigned char buffer[PKT_SIZE];
	char response[PKT_SIZE];

	struct sockaddr_ll send_addr = {0};
	send_addr.sll_family = AF_PACKET;
	send_addr.sll_ifindex = if_nametoindex(cfg.ifname);
	send_addr.sll_halen = ETH_ALEN;
	unsigned char dest_mac[6] = DEST_MAC;
	memcpy(send_addr.sll_addr, dest_mac, ETH_ALEN);

    while (1) {
		memset(buffer, 0, PKT_SIZE);
        int n = recvfrom(sql_server_fd, buffer, sizeof(buffer), 0, NULL, NULL);
        if (n < 0) {
            continue;
        }
		struct tcphdr *tcp_h = (struct tcphdr *) (buffer + tcp_offset);
		const char *payload = (const char *) ((char *)buffer + offset);
		//printf("SQL query received %s\n", payload);
		if(mysql_query(conn, payload)) {
			printf("ERROR");
            continue;
		}

		MYSQL_RES *res = mysql_store_result(conn);
		MYSQL_ROW row = mysql_fetch_row(res);
		/*if (row) {
			printf("Result: %s\n", row[0]);
		}*/
		memset(response, 0, PKT_SIZE);
		memcpy(response, row[0], strlen(row[0]));

		mysql_free_result(res);

		send_pkt(sql_server_fd, response, send_addr, tcp_h);
    }

unload:
    cfg.unload_all = true;
    err = do_unload(&cfg);
    if (err) {
        fprintf(stderr, "Couldn't detach XDP program on iface '%s' : (%d)\n", cfg.ifname, err);
	}

	mysql_close(conn);

cleanup:
    bpf_object__close(obj);
    return err != 0;
}
