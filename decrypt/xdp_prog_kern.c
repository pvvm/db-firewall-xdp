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
#define MAX_PAYLOAD 1440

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
	
	//bpf_printk("%d", val1_test);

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
