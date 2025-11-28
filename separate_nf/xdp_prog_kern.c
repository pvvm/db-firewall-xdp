/* SPDX-License-Identifier: GPL-2.0 */
#include "vmlinux.h"
//#include <linux/bpf.h>
//#include <linux/in.h>
#include <bpf/bpf_helpers.h>
//#include <linux/if_ether.h>
//#include <linux/ip.h>
//#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
//#include <time.h>
//#include <errno.h>

//#include "../common/parsing_helpers.h"

#define ETH_ALEN 6

#define HAS_TLS
#define MAX_PAYLOAD 1440

//#define SEND_TO_TWO_APPS

#ifdef SEND_TO_TWO_APPS

#define SERVER_C_IP_0 192
#define SERVER_C_IP_1 168
#define SERVER_C_IP_2 6
#define SERVER_C_IP_3 4

#define SERVER_D_IP_0 192
#define SERVER_D_IP_1 168
#define SERVER_D_IP_2 6
#define SERVER_D_IP_3 5

#define SERVER_C_MAC_0 0x9c
#define SERVER_C_MAC_1 0xdc
#define SERVER_C_MAC_2 0x71
#define SERVER_C_MAC_3 0x5e
#define SERVER_C_MAC_4 0x2f
#define SERVER_C_MAC_5 0xe1

#define SERVER_D_MAC_0 0x9c
#define SERVER_D_MAC_1 0xdc
#define SERVER_D_MAC_2 0x71
#define SERVER_D_MAC_3 0x5d
#define SERVER_D_MAC_4 0xd5
#define SERVER_D_MAC_5 0x61

#else

#define SERVER_C_IP_0 192
#define SERVER_C_IP_1 168
#define SERVER_C_IP_2 6
#define SERVER_C_IP_3 3

#define SERVER_D1_IP_0 192
#define SERVER_D1_IP_1 168
#define SERVER_D1_IP_2 6
#define SERVER_D1_IP_3 4

#define SERVER_D2_IP_0 192
#define SERVER_D2_IP_1 168
#define SERVER_D2_IP_2 6
#define SERVER_D2_IP_3 5

#define SERVER_C_MAC_0 0x9c
#define SERVER_C_MAC_1 0xdc
#define SERVER_C_MAC_2 0x71
#define SERVER_C_MAC_3 0x5d
#define SERVER_C_MAC_4 0x30
#define SERVER_C_MAC_5 0x51

#define SERVER_D1_MAC_0 0x9c
#define SERVER_D1_MAC_1 0xdc
#define SERVER_D1_MAC_2 0x71
#define SERVER_D1_MAC_3 0x5e
#define SERVER_D1_MAC_4 0x2f
#define SERVER_D1_MAC_5 0xe1

#define SERVER_D2_MAC_0 0x9c
#define SERVER_D2_MAC_1 0xdc
#define SERVER_D2_MAC_2 0x71
#define SERVER_D2_MAC_3 0x5d
#define SERVER_D2_MAC_4 0xd5
#define SERVER_D2_MAC_5 0x61

#endif




struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *params,
    __u32 params__sz, int *err) __ksym;
struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx *ctx) __ksym;
void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_dynptr_from_xdp(struct xdp_md *x, u64 flags, struct bpf_dynptr *ptr__uninit) __ksym;
int bpf_dynptr_adjust(const struct bpf_dynptr *p, __u32 start, __u32 end) __ksym;

struct __crypto_ctx_value {
    struct bpf_crypto_ctx __kptr * ctx;
};

const volatile unsigned int len = 16;
__u32 key_len, authsize;
__u8 key[256] = {};

char deciphered[MAX_PAYLOAD];
char empty[MAX_PAYLOAD] = "";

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

struct array_map {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, int);
    __type(value, struct __crypto_ctx_value);
    __uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} __crypto_ctx_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, char[1400]);
    __uint(max_entries, 124);
} signature_array SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, char[1400]);
    __type(value, __u32);
    __uint(max_entries, 124);
} signature_array_test SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} access_array SEC(".maps");

/*static long callback_fn(struct bpf_map *map, const void *key, void *value, void *ctx)
{
    bpf_printk("OI");
    return 0;
}*/

static __always_inline void change_mac(struct ethhdr *eth, __u8 server_c_d, __u8 server_d1_d2) {

    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);

    if(server_c_d) {
        eth->h_dest[0] = SERVER_C_MAC_0;
        eth->h_dest[1] = SERVER_C_MAC_1;
        eth->h_dest[2] = SERVER_C_MAC_2;
        eth->h_dest[3] = SERVER_C_MAC_3;
        eth->h_dest[4] = SERVER_C_MAC_4;
        eth->h_dest[5] = SERVER_C_MAC_5;
    } else {
		#ifdef SEND_TO_TWO_APPS
        eth->h_dest[0] = SERVER_D_MAC_0;
        eth->h_dest[1] = SERVER_D_MAC_1;
        eth->h_dest[2] = SERVER_D_MAC_2;
        eth->h_dest[3] = SERVER_D_MAC_3;
        eth->h_dest[4] = SERVER_D_MAC_4;
        eth->h_dest[5] = SERVER_D_MAC_5;
		#else
		if(server_d1_d2) {
			eth->h_dest[0] = SERVER_D1_MAC_0;
			eth->h_dest[1] = SERVER_D1_MAC_1;
			eth->h_dest[2] = SERVER_D1_MAC_2;
			eth->h_dest[3] = SERVER_D1_MAC_3;
			eth->h_dest[4] = SERVER_D1_MAC_4;
			eth->h_dest[5] = SERVER_D1_MAC_5;
		} else {
			eth->h_dest[0] = SERVER_D2_MAC_0;
			eth->h_dest[1] = SERVER_D2_MAC_1;
			eth->h_dest[2] = SERVER_D2_MAC_2;
			eth->h_dest[3] = SERVER_D2_MAC_3;
			eth->h_dest[4] = SERVER_D2_MAC_4;
			eth->h_dest[5] = SERVER_D2_MAC_5;
		}
		#endif
    }

}

static __always_inline void change_ip(struct iphdr *iph, __u8 server_c_d, __u8 server_d1_d2) {

    iph->saddr = iph->daddr;

    if(server_c_d) {
        iph->daddr = bpf_htonl((SERVER_C_IP_0 << 24) | 
            (SERVER_C_IP_1 << 16) |
            (SERVER_C_IP_2 << 8) |
            SERVER_C_IP_3);
    } else {
		#ifdef SEND_TO_TWO_APPS
        iph->daddr = bpf_htonl((SERVER_D_IP_0 << 24) | 
            (SERVER_D_IP_1 << 16) |
            (SERVER_D_IP_2 << 8) |
            SERVER_D_IP_3);
		#else
		if(server_d1_d2) {
			iph->daddr = bpf_htonl((SERVER_D1_IP_0 << 24) | 
				(SERVER_D1_IP_1 << 16) |
				(SERVER_D1_IP_2 << 8) |
				SERVER_D1_IP_3);
		} else {
			iph->daddr = bpf_htonl((SERVER_D2_IP_0 << 24) | 
				(SERVER_D2_IP_1 << 16) |
				(SERVER_D2_IP_2 << 8) |
				SERVER_D2_IP_3);
		}
		#endif
    }
}

SEC("xdp")
int decrypt_pkt(struct xdp_md *xdp_ctx)
{
	#ifdef HAS_TLS
    struct __crypto_ctx_value *v;
    struct bpf_crypto_ctx *ctx;
    struct bpf_dynptr psrc, pdst;
	#endif
    __u32 key = 0;

	void *data_end = (void *)(long)xdp_ctx->data_end;
    void *data     = (void *)(long)xdp_ctx->data;

	struct ethhdr *eth_h = data;
	if((void *) (eth_h + 1) > data_end)
		return XDP_DROP;
	
	struct iphdr *ip_h = (struct iphdr *) (eth_h + 1);
	if((void *) (ip_h + 1) > data_end || ip_h->protocol != IPPROTO_TCP)
		return XDP_DROP;

	struct tcphdr *tcp_h = (struct tcphdr *) (ip_h + 1);
	if((void *) (tcp_h + 1) > data_end)
		return XDP_DROP;
	
	#ifdef HAS_TLS

	struct tlshdr *tls_h = (struct tlshdr *) (tcp_h + 1);
	if((void *) (tls_h + 1) > data_end)
		return XDP_DROP;

	struct tdshdr *tds_h = (struct tdshdr *) (tls_h + 1);
	if((void *) (tds_h + 1) > data_end)
		return XDP_DROP;

	#else

	struct tdshdr *tds_h = (struct tdshdr *) (tcp_h + 1);
	if((void *) (tds_h + 1) > data_end)
		return XDP_DROP;

	#endif

	//bpf_printk("%u %u %u %u", tds_h->type, tds_h->status, tds_h->length, tds_h->spid);
	//bpf_printk("%u %u", tds_h->pkt_id, tds_h->window);

	key = 0;

	void *payload_addr = (void *) (tds_h + 1);
	if(payload_addr > data_end)
		return XDP_DROP;

	//bpf_printk("Before: %s", payload_addr);

	#ifdef HAS_TLS

	key = 0;

	v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
    if (!v) {
		bpf_printk("Error accessing crypto map");
        return XDP_DROP;
    }
	ctx = v->ctx;
	if(!ctx) {
		bpf_printk("Error retrieving crypto ctx");
		return XDP_DROP;
	}

	bpf_dynptr_from_xdp(xdp_ctx, 0, &psrc);
	bpf_dynptr_from_mem(deciphered, MAX_PAYLOAD, 0, &pdst);

	bpf_dynptr_adjust(&psrc, 68, 1508);
	bpf_dynptr_adjust(&pdst, 68, 1508);

	int ret = bpf_crypto_decrypt(ctx, &psrc, &pdst, NULL);
	if(ret < 0) {
		bpf_printk("Error while decrypting payload %d", ret);
		return XDP_DROP;
	}
	//bpf_printk("Result: %s", deciphered);
	if(payload_addr + 1024 > data_end) {
		return XDP_DROP;
	}
	__builtin_memcpy(payload_addr, deciphered, 1024);
	//bpf_printk("Result 2: %s", payload_addr);

	#endif

	//char *context = "This string will pass to every callback call";
    //long (*cb_p)(struct bpf_map *, const void *, void *, void *) = &callback_fn;
	//bpf_for_each_map_elem(&signature_array, cb_p, &context, 0);

	/*char *val1 = bpf_map_lookup_elem(&signature_array, &key);
	if (!val1) {
        return XDP_ABORTED;
	}
	bpf_printk("%s", val1);*/

	__u32 *val1_test = bpf_map_lookup_elem(&signature_array_test, deciphered);
	if (val1_test) {
		bpf_printk("Found the signature and filtering!");
        return XDP_ABORTED;
	}
	
	__u8 server_c_d = tcp_h->urg;
	__u8 server_d1_d2 = tcp_h->ack;


    change_mac(eth_h, server_c_d, server_d1_d2);

    change_ip(ip_h, server_c_d, server_d1_d2);

	__u32 value = 0;
    if(server_c_d) {
        for(int i = 0; i < 10; i++) {
            bpf_map_update_elem(&access_array, &key, &value, BPF_ANY);
        }
    } else {
        for(int i = 0; i < 10; i++) {
            bpf_map_update_elem(&access_array, &key, &value, BPF_ANY);
        }
    }

    return XDP_TX;
}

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
		return 1;
	}

	v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
	if (!v) {
		bpf_crypto_ctx_release(ctx);
		return 1;
	}

	old = bpf_kptr_xchg(&v->ctx, ctx);
	if (old) {
		bpf_crypto_ctx_release(old);
		return 1;
	}

	return 0;
}


SEC("syscall")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    __builtin_memcpy(&key, "xablaxablaxablau", sizeof("xablaxablaxablau"));
    //__builtin_memcpy(&cipher, "xauxau", sizeof("xauxau"));
	struct bpf_crypto_ctx *cctx;
	struct bpf_crypto_params params = {
		.type = "skcipher",
		.algo = "ecb(aes)",
		.key_len = 16,
	};
	int err = 0;

	//__builtin_memcpy(&params.algo, cipher, sizeof(cipher));
	__builtin_memcpy(&params.key, key, sizeof(key));
	cctx = bpf_crypto_ctx_create(&params, sizeof(params), &err);

	if (!cctx) {
        bpf_printk("Error while creating crypto ctx");
		return 0;
	}

	err = crypto_ctx_insert(cctx);
	if (err) {
        bpf_printk("Error while inserting crypto ctx to map");
		return 0;
    }

    //bpf_printk("FIM");

	return 0;

}

char _license[] SEC("license") = "GPL";
