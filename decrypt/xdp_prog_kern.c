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

//#define HAS_TLS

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
char cipher[128] = {};
__u32 key_len, authsize;
char dst[256] = {};
__u8 key[256] = {};
long hits = 0;
int status;

char payload[1400];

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

/*static long callback_fn(struct bpf_map *map, const void *key, void *value, void *ctx)
{
    bpf_printk("OI");
    return 0;
}*/

SEC("xdp")
int decrypt_pkt(struct xdp_md *xdp_ctx)
{
    struct __crypto_ctx_value *v;
    struct bpf_crypto_ctx *ctx;
    struct bpf_dynptr psrc, pdst, iv;

    __u32 key = 0;

    v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
    if (!v) {
        status = 0;
		bpf_printk("Error accessing crypto map");
        return XDP_DROP;
    }
	ctx = v->ctx;
	if(!ctx) {
		bpf_printk("Error retrieving crypto ctx");
		return XDP_DROP;
	}

    bpf_dynptr_from_xdp(xdp_ctx, 0, &psrc);
    bpf_dynptr_from_mem(dst, len, 0, &pdst);
    bpf_dynptr_from_mem(dst, 0, 0, &iv);

	void *data_end = (void *)(long)xdp_ctx->data_end;
    void *data     = (void *)(long)xdp_ctx->data;

	struct ethhdr *eth_h = data;
	if((void *) (eth_h + 1) > data_end)
		return XDP_DROP;
	
	struct iphdr *ip_h = (struct iphdr *) (eth_h + 1);
	if((void *) (ip_h + 1) > data_end)
		return XDP_DROP;

	struct tcphdr *tcp_h = (struct tcphdr *) (ip_h + 1);
	if((void *) (tcp_h + 1) > data_end)
		return XDP_DROP;

	bpf_printk("BEFORE %u", __bpf_ntohs(tcp_h->source));
	bpf_printk("BEFORE %u", __bpf_ntohs(tcp_h->dest));

    status = bpf_crypto_encrypt(ctx, &psrc, &pdst, &iv);

	bpf_printk("AFTER %u", __bpf_ntohs(tcp_h->source));
	bpf_printk("AFTER %u", __bpf_ntohs(tcp_h->dest));
	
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
    /*char *val = bpf_map_lookup_elem(&signature_array, &key);
    if (!val) {
        return XDP_ABORTED;
	}

	char msg[] = "hello";
	__builtin_memcpy(val, msg, sizeof(msg));*/
	void *payload_addr = (void *) (tds_h + 1);
	if(payload_addr > data_end)
		return XDP_DROP;
	
	int payload_len = data_end - payload_addr;
	if (payload_len > sizeof(payload) - 1)
		payload_len = sizeof(payload) - 1;
	
	for (int i = 0; i < 1400; i++) {
		if(payload_addr + i >= data_end)
			break;
		payload[i] = *((unsigned char *)payload_addr + i);
	}
	payload[payload_len] = '\0';
	
	bpf_printk("%s", payload);

	//char *context = "This string will pass to every callback call";
    //long (*cb_p)(struct bpf_map *, const void *, void *, void *) = &callback_fn;
	//bpf_for_each_map_elem(&signature_array, cb_p, &context, 0);

	char *val1 = bpf_map_lookup_elem(&signature_array, &key);
	if (!val1) {
        return XDP_ABORTED;
	}
	
	bpf_printk("%s", val1);

	__u32 *val1_test = bpf_map_lookup_elem(&signature_array_test, payload);
	if (!val1_test) {
		bpf_printk("Couldn't find!");
        return XDP_ABORTED;
	}
	
	bpf_printk("%d", val1_test);

    return XDP_PASS;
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
    key_len = authsize = 256;
    __builtin_memcpy(&key, "blable", sizeof("blable"));
    __builtin_memcpy(&cipher, "xauxau", sizeof("xauxau"));
	struct bpf_crypto_ctx *cctx;
	struct bpf_crypto_params params = {
		.type = "skcipher",
		.algo = "ecb(aes)",
		.key_len = 16,
	};
	int err = 0;

    key_len = 32;

	if (!cipher[0] || !key_len || key_len > 256) {
		return 0;
	}

	//__builtin_memcpy(&params.algo, cipher, sizeof(cipher));
	//__builtin_memcpy(&params.key, key, sizeof(key));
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
