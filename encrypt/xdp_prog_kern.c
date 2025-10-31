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

struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *params,
    __u32 params__sz, int *err) __ksym;
struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx *ctx) __ksym;
void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;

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

struct array_map {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, int);
    __type(value, struct __crypto_ctx_value);
    __uint(max_entries, 1);
} __crypto_ctx_map SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} access_array SEC(".maps");

SEC("xdp")
int encrypt_pkt(struct xdp_md *xdp_ctx)
{
    /*struct __crypto_ctx_value *v;
    struct bpf_crypto_ctx *ctx;
    struct bpf_dynptr psrc, pdst, iv;

    u32 key = 0;
    v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);;
    if (!v) {
        status = 0;
        return 0;
    }

    bpf_dynptr_from_xdp(xdp_ctx, 0, &psrc);
    bpf_dynptr_from_mem(dst, len, 0, &pdst);
    bpf_dynptr_from_mem(dst, 0, 0, &iv);

    status = bpf_crypto_encrypt(ctx, xdp_ctx, &pdst, &iv);*/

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
		return err;
	}

	v = bpf_map_lookup_elem(&__crypto_ctx_map, &key);
	if (!v) {
		bpf_crypto_ctx_release(ctx);
		return 0;
	}

	old = bpf_kptr_xchg(&v->ctx, ctx);
	if (old) {
		bpf_crypto_ctx_release(old);
		return 0;
	}

	return 0;
}


SEC("syscall")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    bpf_printk("COMECO");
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

	status = 0;

    key_len = 32;

	if (!cipher[0] || !key_len || key_len > 256) {
		status = 0;
		return 0;
	}

    bpf_printk("MEIO");

	//__builtin_memcpy(&params.algo, cipher, sizeof(cipher));
	//__builtin_memcpy(&params.key, key, sizeof(key));
	cctx = bpf_crypto_ctx_create(&params, sizeof(params), &err);

	if (!cctx) {
		status = err;
        bpf_printk("%d", status);
		return 0;
	}

    bpf_printk("MEIO 2");

	err = crypto_ctx_insert(cctx);
	if (err) {
        bpf_printk("ERROR INSERT");
		status = err;
    }

    bpf_printk("FIM");

	return 0;

}

char _license[] SEC("license") = "GPL";
