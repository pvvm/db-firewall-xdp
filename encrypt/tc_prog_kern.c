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

#define HAS_TLS
#define MAX_PAYLOAD 1456

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *params,
    __u32 params__sz, int *err) __ksym;
struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx *ctx) __ksym;
void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_dynptr_from_xdp(struct xdp_md *x, u64 flags, struct bpf_dynptr *ptr__uninit) __ksym;

struct __crypto_ctx_value {
    struct bpf_crypto_ctx __kptr * ctx;
};

const volatile unsigned int len = 16;
__u32 key_len, authsize;
__u8 key[256] = {};

char cipher[MAX_PAYLOAD];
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
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[MAX_PAYLOAD]);
} payload_map SEC(".maps");

/*static long callback_fn(struct bpf_map *map, const void *key, void *value, void *ctx)
{
    bpf_printk("OI");
    return 0;
}*/

SEC("tc")
int encrypt_pkt(struct __sk_buff *skb)
{

	void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth_h = (struct ethhdr *) data;
	if ((void*)(eth_h + 1) > data_end)
    	return TC_ACT_OK; // packet too short

	struct iphdr *ip_h = (struct iphdr *)(eth_h + 1);
	if ((void*)(ip_h + 1) > data_end)
    	return TC_ACT_OK;

	struct tcphdr *tcp_h = (struct tcphdr *) (ip_h + 1);
	if((void *) (tcp_h + 1) > data_end)
		return TC_ACT_SHOT;

	#ifdef HAS_TLS

	struct tlshdr *tls_h = (struct tlshdr *) (tcp_h + 1);
	if((void *) (tls_h + 1) > data_end)
		return TC_ACT_SHOT;

	struct tdshdr *tds_h = (struct tdshdr *) (tls_h + 1);
	if((void *) (tds_h + 1) > data_end)
		return TC_ACT_SHOT;

	#else

	struct tdshdr *tds_h = (struct tdshdr *) (tcp_h + 1);
	if((void *) (tds_h + 1) > data_end)
		return TC_ACT_SHOT;

	#endif

	void *payload_addr = (void *) (tds_h + 1);

	if(payload_addr > data_end)
		return TC_ACT_SHOT;

	bpf_printk("%s", payload_addr);

	struct __crypto_ctx_value *v;
    struct bpf_crypto_ctx *ctx;
    struct bpf_dynptr psrc, pdst;

	__u32 key = 0;

	__u32 payload_len = data_end - payload_addr;
	if (payload_len > MAX_PAYLOAD - 1)
		payload_len = MAX_PAYLOAD - 1;

	char *payload = bpf_map_lookup_elem(&payload_map, &key);
	if (!payload)
    	return TC_ACT_SHOT;

	for (int i = 0; i < MAX_PAYLOAD; i++) {
		if(payload_addr + i >= data_end)
			break;
		payload[i] = *((unsigned char *)payload_addr + i);
	}
	payload[payload_len] = '\0';
	
	bpf_printk("%s", payload);

	v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
    if (!v) {
		bpf_printk("Error accessing crypto map");
        return TC_ACT_SHOT;
    }
	ctx = v->ctx;
	if(!ctx) {
		bpf_printk("Error retrieving crypto ctx");
		return TC_ACT_SHOT;
	}

	bpf_dynptr_from_mem(payload, MAX_PAYLOAD, 0, &psrc);
	bpf_dynptr_from_mem(cipher, MAX_PAYLOAD, 0, &pdst);

	int ret = bpf_crypto_encrypt(ctx, &psrc, &pdst, NULL);
	bpf_printk("encrypt ret=%d %s\n", ret, payload);
	bpf_printk("%s", cipher);

	bpf_map_update_elem(&payload_map, &key, empty, BPF_ANY);

	return TC_ACT_OK;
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
    __builtin_memcpy(&cipher, "xauxau", sizeof("xauxau"));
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

    bpf_printk("FIM");

	return 0;

}

char _license[] SEC("license") = "GPL";
