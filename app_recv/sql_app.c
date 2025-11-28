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

#define INTERFACE_NAME "ens1f1np1"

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

static void exit_application(int signal)
{
	exit(1);
}

int main(void)
{
	/* Global shutdown handler */
	signal(SIGINT, exit_application);

	MYSQL *conn = start_sql_server();
	if(!conn) {
		printf("Error while configuring MySQL server\n");
		goto unload;
	}

	int sql_server_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if(sql_server_fd < 0) {
		printf("Error while creating socket for SQL\n");
		goto unload;
	}

	struct sockaddr_ll addr = {};
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(INTERFACE_NAME);
    addr.sll_protocol = htons(ETH_P_ALL);

	if (bind(sql_server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        printf("Error while binding socket");
        goto unload;
    }
	printf("Listening...\n");

	int offset = sizeof(struct tdshdr) + sizeof(struct tlshdr) +
		sizeof(struct tcphdr) + sizeof(struct iphdr) + sizeof(struct ethhdr);
	int tcp_offset = sizeof(struct iphdr) + sizeof(struct ethhdr);

	unsigned char buffer[PKT_SIZE];
	char response[PKT_SIZE];

	struct sockaddr_ll send_addr = {0};
	send_addr.sll_family = AF_PACKET;
	send_addr.sll_ifindex = if_nametoindex(INTERFACE_NAME);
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
		printf("SQL query received %s\n", payload);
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
	mysql_close(conn);
    return 1;
}
