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

//#define LIMIT_PACKETS 5000
#define LIMIT_PACKETS 1000

// Packet size needs to be divisible by 16 (AES requirement)
//#define PKT_SIZE 1504

// Packet size -68 (header length) is divisible by 16
#define PKT_SIZE 1508


// 2: 1-1
// 4: 1-3
// 8: 1-7
// 16: 1-15
// 32: 1-31
#define PROPORTION 2

// 10000000: 0.075 Mbps
// 5000000: 0.149
// 2500000: 0.298
// 1250000: 0.596
// 1000000: 0.744
// 750000: 0.986
// 500000: 1.48
// 400000: 1.845
// 350000: 2.094
// 300000: 2.452
// 250000: 2.922
// 225000: 3.265
// 200000: 3.647
// 175000: 4.125
// 150000: 4.855
// 100000: 7.117
// 50000: 14.306
// 0: 1007.87

#define RATE 750000
//#define RATE 350000
//#define RATE 50000


// 2: send to 1 NF server (redirected to 3 apps)
// 1: send to 4 app servers
// 0: send to 2 NF servers (redirected to 2 apps)
#define SEND_TO_APP_SERVERS 2

#define SRC_MAC {0x9c,0xdc,0x71,0x5d,0x41,0x01}
#define SRC_IP "192.168.6.1"

#define DEST_MAC_B1 {0x9c,0xdc,0x71,0x49,0xb8,0xc1}
#define DEST_IP_B1 "192.168.6.2"
#define DEST_MAC_B2 {0x9c,0xdc,0x71,0x5d,0x30,0x51}
#define DEST_IP_B2 "192.168.6.3"

#define DEST_MAC_C1 {0x9c,0xdc,0x71,0x49,0xb8,0xc1}
#define DEST_IP_C1 "192.168.6.2"
#define DEST_MAC_C2 {0x9c,0xdc,0x71,0x5d,0x30,0x51}
#define DEST_IP_C2 "192.168.6.3"
#define DEST_MAC_D1 {0x9c,0xdc,0x71,0x5e,0x2f,0xe1}
#define DEST_IP_D1 "192.168.6.4"
#define DEST_MAC_D2 {0x9c,0xdc,0x71,0x5d,0xd5,0x61}
#define DEST_IP_D2 "192.168.6.5"

#define SQL_QUERY "SELECT COUNT(*) AS total_employees FROM employees"

bool b1_or_b2 = false;

bool c1_or_c2 = false;
bool d1_or_d2 = false;

static const char *default_filename = "tc_prog_kern.o";

static const char *default_progname = "encrypt_pkt";

bool stop = false;

int continue_sending = 0;

int num_pkts_sent = 0;

double total_rate = 0;
int num_iter = 0;

struct array_time {
	uint64_t latency;
	bool recvd;
};

struct array_time *array_time_c;
struct array_time *array_time_d;

uint32_t send_c_counter = 0;
uint32_t send_d_counter = 0;

struct config cfg = {
		.ifindex   = -1,
		.do_unload = false,
};

struct recv_thread_arg {
	int socket_fd;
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

int send_pkt(int ifindex, int fd, int server_c_d, __u32 seq_num) {

	if (ifindex == 0)
		return -1;

	struct sockaddr_ll saddr = {0};
	saddr.sll_family = AF_PACKET;
	saddr.sll_ifindex = ifindex;
	saddr.sll_halen = ETH_ALEN;

	unsigned char buf[PKT_SIZE];
	memset(buf, 0, PKT_SIZE);

	struct ethhdr *eth_h = (struct ethhdr *)buf;
	unsigned char src_mac[6] = SRC_MAC;
	if(SEND_TO_APP_SERVERS == 2) {
		unsigned char dest_mac[6] = DEST_MAC_B1;
		memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
		memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
		
	} else if(SEND_TO_APP_SERVERS == 1) {
		if(server_c_d) {
			if(c1_or_c2) {
				unsigned char dest_mac[6] = DEST_MAC_C1;
				memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
				memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
			} else {
				unsigned char dest_mac[6] = DEST_MAC_C2;
				memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
				memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
			}
		} else {
			if(d1_or_d2) {
				unsigned char dest_mac[6] = DEST_MAC_D1;
				memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
				memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
			} else {
				unsigned char dest_mac[6] = DEST_MAC_D2;
				memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
				memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
			}
		}
	} else {
		if(b1_or_b2) {
			unsigned char dest_mac[6] = DEST_MAC_B1;
			memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
			memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
		} else {
			unsigned char dest_mac[6] = DEST_MAC_B2;
			memcpy(eth_h->h_dest, dest_mac, ETH_ALEN);
			memcpy(saddr.sll_addr, dest_mac, ETH_ALEN);
		}
	}
	eth_h->h_proto = htons(ETH_P_IP);
	memcpy(eth_h->h_source, src_mac, ETH_ALEN);
	
	struct iphdr *ip_h = (struct iphdr *)((char *)buf + sizeof(struct ethhdr));
	ip_h->version = 4;
	ip_h->ihl = 5;
	ip_h->tot_len = htons(PKT_SIZE - sizeof(struct ethhdr));
	ip_h->protocol = IPPROTO_TCP;
	ip_h->saddr = inet_addr(SRC_IP);
	ip_h->id = 0;
	ip_h->ttl = 64;
	ip_h->check = 0;

	if(SEND_TO_APP_SERVERS == 2) {
		ip_h->daddr = inet_addr(DEST_IP_B1);
		if(server_c_d)
			c1_or_c2 = !c1_or_c2;
		else
			d1_or_d2 = !d1_or_d2;

	} else if(SEND_TO_APP_SERVERS == 1) {
		if(server_c_d) {
			if(c1_or_c2) {
				ip_h->daddr = inet_addr(DEST_IP_C1);
			} else {
				ip_h->daddr = inet_addr(DEST_IP_C2);
			}
			c1_or_c2 = !c1_or_c2;
		} else {
			if(d1_or_d2) {
				ip_h->daddr = inet_addr(DEST_IP_D1);
			} else {
				ip_h->daddr = inet_addr(DEST_IP_D2);
			}
			d1_or_d2 = !d1_or_d2;
		}
	} else {
		if(b1_or_b2) {
			ip_h->daddr = inet_addr(DEST_IP_B1);
		} else {
			ip_h->daddr = inet_addr(DEST_IP_B2);
		}
		b1_or_b2 = !b1_or_b2;
	}
	
	struct tcphdr *tcp_h = (struct tcphdr *)((char *)ip_h + sizeof(struct iphdr));
	tcp_h->source = htons(123);
	tcp_h->dest = htons(456);
	tcp_h->doff = 5;	
	tcp_h->check = 0;
	tcp_h->seq = htonl(seq_num);
	if(server_c_d) {
		tcp_h->urg = 1;
	} else {
		tcp_h->urg = 0;
		tcp_h->ack = d1_or_d2;
	}

	struct tlshdr *tls_h = (struct tlshdr *)((char *)tcp_h + sizeof(struct tcphdr));
	tls_h->version = 77;

	struct tdshdr *tds_h = (struct tdshdr *)((char *)tls_h + sizeof(struct tlshdr));
	tds_h->window = 12;
	
	unsigned char *payload = (unsigned char *) ((char *)tds_h + sizeof(struct tdshdr));
	memcpy(payload, SQL_QUERY, sizeof(SQL_QUERY));
	//printf("%s", payload);
	
	ssize_t nw = sendto(fd, buf, PKT_SIZE, 0, (struct sockaddr*)&saddr, sizeof(saddr));
	if (nw < 0) {
		printf("Error while running sendto\n");
	}
	return 0;
}

void* recv_pkt(void* arg) {
	struct recv_thread_arg * recv_arg = (struct recv_thread_arg *) arg;

	unsigned char buffer[PKT_SIZE];
	/*int offset = sizeof(struct tdshdr) + sizeof(struct tlshdr) +
		sizeof(struct tcphdr) + sizeof(struct iphdr) + sizeof(struct ethhdr);*/
		
	int tcp_offset = sizeof(struct iphdr) + sizeof(struct ethhdr);
	struct timespec recv_time;

	while(num_pkts_sent < LIMIT_PACKETS) {
		int n = recvfrom(recv_arg->socket_fd, buffer, sizeof(buffer), 0, NULL, NULL);
        if (n < 0) {
            continue;
        }
		struct tcphdr* tcp_h = (struct tcphdr *) (buffer + tcp_offset);
		//const char *payload = (const char *) ((char *)buffer + offset);
		//printf("SQL response received %s\n", payload);
		__u32 seq_num = ntohl(tcp_h->seq);

		clock_gettime(CLOCK_REALTIME, &recv_time);
		if(tcp_h->urg) {
			array_time_c[seq_num].latency = (recv_time.tv_sec * 1000000000LL + recv_time.tv_nsec) - array_time_c[seq_num].latency;
			array_time_c[seq_num].recvd = true;
		} else {
			array_time_d[seq_num].latency = (recv_time.tv_sec * 1000000000LL + recv_time.tv_nsec) - array_time_d[seq_num].latency;
			array_time_d[seq_num].recvd = true;
		}
	}
    return NULL;
}

void* show_stats(void* arg) {
	uint32_t last_c_counter = 0;
	uint32_t last_d_counter = 0;

	uint32_t interval_c_counter = 0;
	uint32_t interval_d_counter = 0;
	double rate_c = 0;
	double rate_d = 0;
	
	while(num_pkts_sent < LIMIT_PACKETS) {
		interval_c_counter = send_c_counter - last_c_counter;
		interval_d_counter = send_d_counter - last_d_counter;

		rate_c = (double) interval_c_counter * PKT_SIZE * 8 / 1e9;
		rate_d = (double) interval_d_counter * PKT_SIZE * 8 / 1e9;
		total_rate += rate_c + rate_d;

		printf("Num pkts sent: %u\n", send_c_counter + send_d_counter);
		printf("C rate: %lf Gbps\n", rate_c);
		printf("D rate: %lf Gbps\n\n", rate_d);

		last_c_counter = send_c_counter;
		last_d_counter = send_d_counter;

		num_iter += 1;
		sleep(1);
	}
	return NULL;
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

	array_time_c = malloc(LIMIT_PACKETS * sizeof(struct array_time));
    array_time_d = malloc(LIMIT_PACKETS * sizeof(struct array_time));
    for(int i = 0; i < LIMIT_PACKETS; i++) {
        array_time_c[i].latency = 0;
        array_time_d[i].latency = 0;
		array_time_c[i].recvd = false;
        array_time_d[i].recvd = false;
    }

	int socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (socket_fd < 0) {
		printf("Error while creating socket");
		return -1;
	}

	struct sockaddr_ll addr = {};
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(cfg.ifname);
    addr.sll_protocol = htons(ETH_P_ALL);

	if (bind(socket_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        printf("Error while binding socket");
		close(socket_fd);
        goto cleanup;
    }

	pthread_t stats_thread;
	pthread_create(&stats_thread, NULL, show_stats, NULL);

	pthread_t recv_thread;
	struct recv_thread_arg arg = {socket_fd};
	pthread_create(&recv_thread, NULL, recv_pkt, &arg);

	int server_c_d = 0;
	__u32 seq_num = 0;

	struct timespec send_time;

    /*while(continue_sending == 0) {
        (void)!scanf("%d", &continue_sending);*/
	for(num_pkts_sent = 0; num_pkts_sent < LIMIT_PACKETS; num_pkts_sent++) {
		if(rand() % PROPORTION == 0) {
			server_c_d = 1;
			send_c_counter++;
		} else {
			server_c_d = 0;
			send_d_counter++;
		}
		send_pkt(if_nametoindex(cfg.ifname), socket_fd, server_c_d, seq_num);
        
		clock_gettime(CLOCK_REALTIME, &send_time);
		if(server_c_d) {
			array_time_c[seq_num].latency = send_time.tv_sec * 1000000000LL + send_time.tv_nsec;
		} else {
			array_time_d[seq_num].latency = send_time.tv_sec * 1000000000LL + send_time.tv_nsec;
		}

		for(int j = 0; j < RATE; j++) {
			rand();
		}
		seq_num++;
    }

	double latency_per_pkt;
	double avg_latency_c = 0;
    double avg_latency_d = 0;
    uint64_t num_recvd_pkts_c = 0;
    uint64_t num_recvd_pkts_d = 0;

	for(int i = 0; i < LIMIT_PACKETS; i++) {
        latency_per_pkt = (double)array_time_c[i].latency;
        if(array_time_c[i].recvd) {
            avg_latency_c += latency_per_pkt;
            num_recvd_pkts_c += 1;
        }

        latency_per_pkt = (double)array_time_d[i].latency;
        if(array_time_d[i].recvd) {
            avg_latency_d += latency_per_pkt;
            num_recvd_pkts_d += 1;
        }
    }

	printf("Average latency for %lu packets received from C: %.02f ms\n\n", num_recvd_pkts_c, avg_latency_c / num_recvd_pkts_c / 1000000);

    printf("Average latency for %lu packets received from D: %.02f ms\n\n", num_recvd_pkts_d, avg_latency_d / num_recvd_pkts_d / 1000000);

	printf("Rate of packets received in C: %f\nRate of packets received in D: %f\n",
        (double) num_recvd_pkts_c / send_c_counter,
        (double) num_recvd_pkts_d / send_d_counter);

	printf("Average TX rate (C + D): %lf\n", total_rate / (num_iter - 1) * 1000);

	close(socket_fd);
cleanup:
    err = bpf_tc_detach(&hook, &opts);
	if (err) {
		printf("bpf_tc_detach failed: %d\n", err);
	}
	bpf_tc_hook_destroy(&hook);
	bpf_object__close(obj);
    return err != 0;
}
