/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <time.h>

#include "../common/parsing_helpers.h"

#define BALANCED false

#define SERVER_A_IP_0 192
#define SERVER_A_IP_1 168
#define SERVER_A_IP_2 6
#define SERVER_A_IP_3 3

#define SERVER_B_IP_0 192
#define SERVER_B_IP_1 168
#define SERVER_B_IP_2 6
#define SERVER_B_IP_3 4

#define SERVER_A_MAC_0 0x9c
#define SERVER_A_MAC_1 0xdc
#define SERVER_A_MAC_2 0x71
#define SERVER_A_MAC_3 0x56
#define SERVER_A_MAC_4 0xaf
#define SERVER_A_MAC_5 0xe5

#define SERVER_B_MAC_0 0x9c
#define SERVER_B_MAC_1 0xdc
#define SERVER_B_MAC_2 0x71
#define SERVER_B_MAC_3 0x56
#define SERVER_B_MAC_4 0xaf
#define SERVER_B_MAC_5 0x85

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} access_array SEC(".maps");

__u64 total_sum = 0;
__u64 count_pkts = 0;

static __always_inline void change_mac(struct ethhdr *eth, __u8 server_a_b) {

    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);

    if(server_a_b) {
        eth->h_dest[0] = SERVER_A_MAC_0;
        eth->h_dest[1] = SERVER_A_MAC_1;
        eth->h_dest[2] = SERVER_A_MAC_2;
        eth->h_dest[3] = SERVER_A_MAC_3;
        eth->h_dest[4] = SERVER_A_MAC_4;
        eth->h_dest[5] = SERVER_A_MAC_5;
    } else {
        eth->h_dest[0] = SERVER_B_MAC_0;
        eth->h_dest[1] = SERVER_B_MAC_1;
        eth->h_dest[2] = SERVER_B_MAC_2;
        eth->h_dest[3] = SERVER_B_MAC_3;
        eth->h_dest[4] = SERVER_B_MAC_4;
        eth->h_dest[5] = SERVER_B_MAC_5;
    }

}

static __always_inline void change_ip(struct iphdr *iph, __u8 server_a_b) {

    iph->saddr = iph->daddr;

    if(server_a_b) {
        iph->daddr = bpf_htonl((SERVER_A_IP_0 << 24) | 
            (SERVER_A_IP_1 << 16) |
            (SERVER_A_IP_2 << 8) |
            SERVER_A_IP_3);
    } else {
        iph->daddr = bpf_htonl((SERVER_B_IP_0 << 24) | 
            (SERVER_B_IP_1 << 16) |
            (SERVER_B_IP_2 << 8) |
            SERVER_B_IP_3);
    }
}

SEC("xdp")
int testing_timer(struct xdp_md *ctx)
{
    __u32 key = 0;
    __u32 value = 0;

    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    struct iphdr *iph = (struct iphdr *)(eth + 1);
    if((void *)(iph + 1) > data_end)
        return XDP_DROP;

    struct tcphdr *tcph = (struct tcphdr *)(iph + 1);
    if((void *)(tcph + 1) > data_end)
        return XDP_DROP;
    
    __u8 server_a_b = tcph->urg;

    change_mac(eth, server_a_b);

    change_ip(iph, server_a_b);

    #if BALANCED
    //__u64 before = bpf_ktime_get_ns();
    for(int i = 0; i < 10; i++) {
        bpf_map_update_elem(&access_array, &key, &value, BPF_ANY);
    }
    //__u64 after = bpf_ktime_get_ns();

    /*total_sum += (after - before);
    count_pkts += 1;
    if(count_pkts % 1000000 == 0) {
        bpf_printk("%lu", total_sum);
        total_sum = 0;
    }*/
    #else
    if(server_a_b) {
        for(int i = 0; i < 10; i++) {
            bpf_map_update_elem(&access_array, &key, &value, BPF_ANY);
        }
    } else {
        for(int i = 0; i < 10; i++) {
            bpf_map_update_elem(&access_array, &key, &value, BPF_ANY);
        }
    }
    #endif

    return XDP_TX;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    // print a short message into trace_pipe so we can verify it executed
    bpf_printk("ebpf: openat triggered, pid=%d\n", bpf_get_current_pid_tgid() >> 32);
    return 0;
}

/*

static inline int crypto_ctx_insert(struct bpf_crypto_ctx *ctx)
{
	struct __crypto_ctx_value local, *v;
	struct bpf_crypto_ctx *old;
	__u32 key = 0;
	int err;

	local.ctx = NULL;
	err = bpf_map_update_elem(&__crypto_ctx_map, &key, &local, 0);
	if (err) {
		bpf_crypto_ctx_release(ctx);
		return err;
	}

	v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
	if (!v) {
		bpf_crypto_ctx_release(ctx);
		return -ENOENT;
	}

	old = bpf_kptr_xchg(&v->ctx, ctx);
	if (old) {
		bpf_crypto_ctx_release(old);
		return -EEXIST;
	}

	return 0;
}


SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct bpf_crypto_ctx *cctx;
	struct bpf_crypto_params params = {
		.type = "skcipher",
		.key_len = key_len,
		.authsize = authsize,
	};
	int err = 0;

	status = 0;

	if (!cipher[0] || !key_len || key_len > 256) {
		status = -EINVAL;
		return 0;
	}

	__builtin_memcpy(&params.algo, cipher, sizeof(cipher));
	__builtin_memcpy(&params.key, key, sizeof(key));
	cctx = bpf_crypto_ctx_create(&params, sizeof(params), &err);

	if (!cctx) {
		status = err;
		return 0;
	}

	err = crypto_ctx_insert(cctx);
	if (err && err != -EEXIST)
		status = err;

    bpf_printk("");

	return 0;

}
*/

char _license[] SEC("license") = "GPL";
