/* SPDX-License-Identifier: MIT */
/*
 * Pre-submission permission validation for liburing.
 *
 * Implements the Request -> Target -> Operation -> Validation result
 * pipeline described in liburing/perm.h.  The policy engine is independent
 * of an io_uring ring; the ticket/submit helpers gate the real enqueue path
 * so that a denied request never reserves an SQE slot or advances the SQ
 * tail.
 *
 * The file is written to build both against glibc and against the nolibc
 * configuration used by the default configure: it only relies on the
 * liburing syscall wrappers and the malloc/memset shims from lib.h.
 */

#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>

#include "lib.h"
#include "syscall.h"
#include "liburing.h"
#include "liburing/perm.h"

/* ------------------------------------------------------------------ */
/* Small self-contained string / formatting helpers (nolibc safe)      */
/* ------------------------------------------------------------------ */

static size_t perm_strlen(const char *s)
{
	size_t n = 0;

	if (!s)
		return 0;
	while (s[n] != '\0')
		n++;
	return n;
}

static void perm_copy(void *dst, const void *src, size_t n)
{
	unsigned char *d = dst;
	const unsigned char *s = src;

	while (n--)
		*d++ = *s++;
}

static uint64_t perm_mix64(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static void msg_append(struct io_uring_perm_result *r, const char *s)
{
	size_t cur = perm_strlen(r->message);
	size_t n;

	if (cur >= sizeof(r->message) - 1 || !s)
		return;
	n = perm_strlen(s);
	if (n > sizeof(r->message) - 1 - cur)
		n = sizeof(r->message) - 1 - cur;
	perm_copy(r->message + cur, s, n);
	r->message[cur + n] = '\0';
}

static void msg_append_u64(struct io_uring_perm_result *r, uint64_t v)
{
	char tmp[24];
	char rev[24];
	size_t i = 0, j = 0;

	if (v == 0) {
		tmp[i++] = '0';
	} else {
		while (v && j < sizeof(rev)) {
			rev[j++] = (char) ('0' + v % 10);
			v /= 10;
		}
		while (j)
			tmp[i++] = rev[--j];
	}
	tmp[i] = '\0';
	msg_append(r, tmp);
}

/* ------------------------------------------------------------------ */
/* Operation / reason naming and opcode mapping                       */
/* ------------------------------------------------------------------ */

static const char *const perm_op_names[IO_URING_PERM_OP_NR] = {
	[IO_URING_PERM_OP_UNKNOWN]	= "UNKNOWN",
	[IO_URING_PERM_OP_READ]	= "READ",
	[IO_URING_PERM_OP_WRITE]	= "WRITE",
	[IO_URING_PERM_OP_FSYNC]	= "FSYNC",
	[IO_URING_PERM_OP_OPEN]		= "OPEN",
	[IO_URING_PERM_OP_CLOSE]	= "CLOSE",
	[IO_URING_PERM_OP_UNLINK]	= "UNLINK",
	[IO_URING_PERM_OP_RENAME]	= "RENAME",
	[IO_URING_PERM_OP_STAT]	= "STAT",
	[IO_URING_PERM_OP_ACCEPT]	= "ACCEPT",
	[IO_URING_PERM_OP_CONNECT]	= "CONNECT",
	[IO_URING_PERM_OP_SEND]		= "SEND",
	[IO_URING_PERM_OP_RECV]		= "RECV",
	[IO_URING_PERM_OP_POLL]		= "POLL",
	[IO_URING_PERM_OP_NOP]		= "NOP",
	[IO_URING_PERM_OP_OTHER]	= "OTHER",
};

const char *io_uring_perm_op_str(enum io_uring_perm_op op)
{
	if ((unsigned) op < IO_URING_PERM_OP_NR && perm_op_names[op])
		return perm_op_names[op];
	return "UNKNOWN";
}

static const char *const perm_reason_names[IO_URING_PERM_REASON_NR] = {
	[IO_URING_PERM_REASON_OK]			= "OK",
	[IO_URING_PERM_REASON_BAD_REQUEST]		= "BAD_REQUEST",
	[IO_URING_PERM_REASON_OP_UNKNOWN]		= "OP_UNKNOWN",
	[IO_URING_PERM_REASON_NO_RULE]			= "NO_RULE",
	[IO_URING_PERM_REASON_RULE_DENY]		= "RULE_DENY",
	[IO_URING_PERM_REASON_TARGET_MISSING]		= "TARGET_MISSING",
	[IO_URING_PERM_REASON_TARGET_ACCESS]		= "TARGET_ACCESS",
	[IO_URING_PERM_REASON_TARGET_REPLACED]		= "TARGET_REPLACED",
	[IO_URING_PERM_REASON_TARGET_MISMATCH]		= "TARGET_MISMATCH",
	[IO_URING_PERM_REASON_DUPLICATE]		= "DUPLICATE",
	[IO_URING_PERM_REASON_SQ_FULL]			= "SQ_FULL",
	[IO_URING_PERM_REASON_INTERNAL]			= "INTERNAL",
};

const char *io_uring_perm_reason_str(enum io_uring_perm_reason reason)
{
	if ((unsigned) reason < IO_URING_PERM_REASON_NR &&
	    perm_reason_names[reason])
		return perm_reason_names[reason];
	return "UNKNOWN_REASON";
}

enum io_uring_perm_op io_uring_perm_op_from_opcode(int opcode)
{
	switch (opcode) {
	case IORING_OP_NOP:
	case IORING_OP_NOP128:
		return IO_URING_PERM_OP_NOP;
	case IORING_OP_READ:
	case IORING_OP_READV:
	case IORING_OP_READ_FIXED:
	case IORING_OP_READ_MULTISHOT:
	case IORING_OP_READV_FIXED:
		return IO_URING_PERM_OP_READ;
	case IORING_OP_WRITE:
	case IORING_OP_WRITEV:
	case IORING_OP_WRITE_FIXED:
	case IORING_OP_WRITEV_FIXED:
		return IO_URING_PERM_OP_WRITE;
	case IORING_OP_FSYNC:
		return IO_URING_PERM_OP_FSYNC;
	case IORING_OP_OPENAT:
	case IORING_OP_OPENAT2:
		return IO_URING_PERM_OP_OPEN;
	case IORING_OP_CLOSE:
		return IO_URING_PERM_OP_CLOSE;
	case IORING_OP_UNLINKAT:
		return IO_URING_PERM_OP_UNLINK;
	case IORING_OP_RENAMEAT:
		return IO_URING_PERM_OP_RENAME;
	case IORING_OP_STATX:
		return IO_URING_PERM_OP_STAT;
	case IORING_OP_ACCEPT:
		return IO_URING_PERM_OP_ACCEPT;
	case IORING_OP_CONNECT:
		return IO_URING_PERM_OP_CONNECT;
	case IORING_OP_SEND:
	case IORING_OP_SENDMSG:
	case IORING_OP_SEND_ZC:
	case IORING_OP_SENDMSG_ZC:
		return IO_URING_PERM_OP_SEND;
	case IORING_OP_RECV:
	case IORING_OP_RECVMSG:
	case IORING_OP_RECV_ZC:
		return IO_URING_PERM_OP_RECV;
	case IORING_OP_POLL_ADD:
	case IORING_OP_POLL_REMOVE:
		return IO_URING_PERM_OP_POLL;
	default:
		if (opcode < 0 || opcode >= IORING_OP_LAST)
			return IO_URING_PERM_OP_UNKNOWN;
		return IO_URING_PERM_OP_OTHER;
	}
}

/* ------------------------------------------------------------------ */
/* Target inspection                                                   */
/* ------------------------------------------------------------------ */

static int perm_stat_target(const struct io_uring_perm_target *t,
			    struct stat *st)
{
	if (t->fd >= 0)
		return __sys_fstat(t->fd, st);
	if (t->path)
		return __sys_newfstatat(AT_FDCWD, t->path, st,
					AT_SYMLINK_NOFOLLOW);
	return -EINVAL;
}

int io_uring_perm_resolve_target(struct io_uring_perm_target *t)
{
	struct stat st;
	int rc;

	if (!t)
		return -EINVAL;
	rc = perm_stat_target(t, &st);
	if (rc < 0)
		return rc;

	t->dev = st.st_dev;
	t->ino = st.st_ino;
	t->mode = st.st_mode;
	t->flags |= IO_URING_PERM_TARGET_IDENTITY;
	if (t->fd >= 0)
		t->flags |= IO_URING_PERM_TARGET_FD;
	if (t->path)
		t->flags |= IO_URING_PERM_TARGET_PATH;
	return 0;
}

int io_uring_perm_target_identity_equal(const struct io_uring_perm_target *a,
				       const struct io_uring_perm_target *b)
{
	if (!a || !b)
		return 0;
	if (!(a->flags & IO_URING_PERM_TARGET_IDENTITY) ||
	    !(b->flags & IO_URING_PERM_TARGET_IDENTITY))
		return 0;
	return a->dev == b->dev && a->ino == b->ino &&
	       (a->dev != 0 || a->ino != 0);
}

/*
 * Fresh target inspection for the validation flow.  Fills cur_dev/cur_ino
 * on success and returns 0, or a negative errno.
 */
static int perm_inspect_target(const struct io_uring_perm_target *t,
			       struct io_uring_perm_result *r)
{
	struct stat st;
	int rc = perm_stat_target(t, &st);

	if (rc < 0)
		return rc;
	r->cur_dev = st.st_dev;
	r->cur_ino = st.st_ino;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Duplicate-request tracking (open addressing, single table)          */
/* ------------------------------------------------------------------ */

#define PERM_DEDUP_EMPTY	0ULL
#define PERM_DEDUP_TOMB		UINT64_MAX

struct perm_dedup {
	uint64_t *keys;
	uint32_t cap;
	uint32_t count;
};

static uint64_t perm_dedup_norm(uint64_t key)
{
	key = perm_mix64(key);
	if (key == PERM_DEDUP_EMPTY)
		key = 1;
	else if (key == PERM_DEDUP_TOMB)
		key = PERM_DEDUP_TOMB - 1;
	return key;
}

static int perm_dedup_init(struct perm_dedup *d, uint32_t capacity)
{
	uint32_t slots = 64;

	if (capacity > UINT32_MAX / 2)
		capacity = UINT32_MAX / 2;
	while (slots < capacity * 2u)
		slots <<= 1;

	d->keys = malloc((size_t) slots * sizeof(*d->keys));
	if (!d->keys)
		return -ENOMEM;
	memset(d->keys, 0, (size_t) slots * sizeof(*d->keys));
	d->cap = slots;
	d->count = 0;
	return 0;
}

static void perm_dedup_free(struct perm_dedup *d)
{
	if (!d)
		return;
	free(d->keys);
	d->keys = NULL;
	d->cap = 0;
	d->count = 0;
}

static void perm_dedup_clear(struct perm_dedup *d)
{
	if (!d->keys)
		return;
	memset(d->keys, 0, (size_t) d->cap * sizeof(*d->keys));
	d->count = 0;
}

static int perm_dedup_grow(struct perm_dedup *d)
{
	uint32_t ncap = d->cap << 1;
	uint64_t *nkeys;
	uint32_t i;

	nkeys = malloc((size_t) ncap * sizeof(*nkeys));
	if (!nkeys)
		return -ENOMEM;
	memset(nkeys, 0, (size_t) ncap * sizeof(*nkeys));

	for (i = 0; i < d->cap; i++) {
		uint64_t k = d->keys[i];
		uint32_t j;

		if (k == PERM_DEDUP_EMPTY || k == PERM_DEDUP_TOMB)
			continue;
		j = (uint32_t) (perm_mix64(k) & (ncap - 1));
		while (nkeys[j] != PERM_DEDUP_EMPTY)
			j = (j + 1) & (ncap - 1);
		nkeys[j] = k;
	}

	free(d->keys);
	d->keys = nkeys;
	d->cap = ncap;
	return 0;
}

/*
 * Claim @key for this request.  Returns 0 when the key was newly recorded,
 * 1 when it was already present (duplicate), or a negative errno.
 */
static int perm_dedup_claim(struct perm_dedup *d, uint64_t key)
{
	uint32_t probe;
	uint32_t tomb = UINT32_MAX;

	key = perm_dedup_norm(key);
	if (d->count + 1 >= d->cap * 3u / 4u) {
		if (perm_dedup_grow(d) < 0)
			return -ENOMEM;
	}

	probe = (uint32_t) (perm_mix64(key) & (d->cap - 1));
	for (;;) {
		uint64_t k = d->keys[probe];

		if (k == key)
			return 1;
		if (k == PERM_DEDUP_EMPTY) {
			uint32_t slot = (tomb != UINT32_MAX) ? tomb : probe;
			d->keys[slot] = key;
			d->count++;
			return 0;
		}
		if (k == PERM_DEDUP_TOMB && tomb == UINT32_MAX)
			tomb = probe;
		probe = (probe + 1) & (d->cap - 1);
	}
}

static void perm_dedup_release(struct perm_dedup *d, uint64_t key)
{
	uint32_t probe;

	key = perm_dedup_norm(key);
	probe = (uint32_t) (perm_mix64(key) & (d->cap - 1));
	for (;;) {
		uint64_t k = d->keys[probe];

		if (k == PERM_DEDUP_EMPTY)
			return;
		if (k == key) {
			d->keys[probe] = PERM_DEDUP_TOMB;
			d->count--;
			return;
		}
		probe = (probe + 1) & (d->cap - 1);
	}
}

static uint64_t perm_request_key(const struct io_uring_perm_request *req)
{
	uint64_t h = 0xd1b54a32d192ed03ULL;
	const unsigned char *p;
	size_t len;

	/* Explicit caller ids live in a separate domain from fingerprints. */
	if (req->id != 0)
		return perm_mix64(req->id ^ 0x6a09e667f3bcc909ULL);

	h = perm_mix64(h ^ (uint64_t) req->op);
	h = perm_mix64(h ^ (uint64_t) (uint32_t) req->opcode);
	h = perm_mix64(h ^ req->user_data);
	h = perm_mix64(h ^ (uint64_t) (uint32_t) req->target.fd);
	h = perm_mix64(h ^ (uint64_t) req->flags);
	h = perm_mix64(h ^ (uint64_t) req->target.dev);
	h = perm_mix64(h ^ (uint64_t) req->target.ino);

	p = (const unsigned char *) req->target.path;
	len = perm_strlen(req->target.path);
	for (size_t i = 0; i < len; i++)
		h = perm_mix64(h ^ p[i]);
	return h;
}

/* ------------------------------------------------------------------ */
/* Policy                                                              */
/* ------------------------------------------------------------------ */

struct io_uring_perm_policy {
	enum io_uring_perm_decision default_decision;
	struct io_uring_perm_rule *rules;
	unsigned int nr_rules;
	unsigned int cap_rules;
	struct perm_dedup dedup;
	io_uring_perm_log_fn logger;
	void *logger_priv;
	struct io_uring_perm_stats stats;
};

struct io_uring_perm_policy *io_uring_perm_policy_new(
	enum io_uring_perm_decision default_decision)
{
	struct io_uring_perm_policy *pol;

	pol = malloc(sizeof(*pol));
	if (!pol)
		return NULL;
	memset(pol, 0, sizeof(*pol));
	pol->default_decision = (default_decision == IO_URING_PERM_ALLOW) ?
				IO_URING_PERM_ALLOW : IO_URING_PERM_DENY;
	pol->logger = io_uring_perm_default_logger;
	if (perm_dedup_init(&pol->dedup, 1024) != 0) {
		free(pol);
		return NULL;
	}
	return pol;
}

void io_uring_perm_policy_free(struct io_uring_perm_policy *pol)
{
	if (!pol)
		return;
	free(pol->rules);
	perm_dedup_free(&pol->dedup);
	free(pol);
}

int io_uring_perm_policy_add_rule(struct io_uring_perm_policy *pol,
				 const struct io_uring_perm_rule *rule)
{
	struct io_uring_perm_rule *rules;
	unsigned int ncap;

	if (!pol || !rule)
		return -EINVAL;

	if (pol->nr_rules == pol->cap_rules) {
		ncap = pol->cap_rules ? pol->cap_rules * 2 : 8;
		rules = malloc((size_t) ncap * sizeof(*rules));
		if (!rules)
			return -ENOMEM;
		if (pol->rules)
			perm_copy(rules, pol->rules,
				  (size_t) pol->nr_rules * sizeof(*rules));
		free(pol->rules);
		pol->rules = rules;
		pol->cap_rules = ncap;
	}
	perm_copy(&pol->rules[pol->nr_rules], rule, sizeof(*rule));
	pol->nr_rules++;
	return 0;
}

int io_uring_perm_policy_set_default(struct io_uring_perm_policy *pol,
				    enum io_uring_perm_decision decision)
{
	if (!pol)
		return -EINVAL;
	pol->default_decision = (decision == IO_URING_PERM_ALLOW) ?
				IO_URING_PERM_ALLOW : IO_URING_PERM_DENY;
	return 0;
}

int io_uring_perm_policy_dedup_init(struct io_uring_perm_policy *pol,
				   unsigned int capacity)
{
	if (!pol)
		return -EINVAL;
	perm_dedup_free(&pol->dedup);
	return perm_dedup_init(&pol->dedup, capacity ? capacity : 1024);
}

void io_uring_perm_policy_dedup_clear(struct io_uring_perm_policy *pol)
{
	if (pol)
		perm_dedup_clear(&pol->dedup);
}

void io_uring_perm_policy_stats(const struct io_uring_perm_policy *pol,
			       struct io_uring_perm_stats *stats)
{
	if (!pol || !stats)
		return;
	perm_copy(stats, &pol->stats, sizeof(*stats));
}

void io_uring_perm_policy_set_logger(struct io_uring_perm_policy *pol,
				    io_uring_perm_log_fn logger, void *priv)
{
	if (!pol)
		return;
	pol->logger = logger;
	pol->logger_priv = priv;
}

const char *io_uring_perm_result_message(const struct io_uring_perm_result *res)
{
	if (!res)
		return "";
	if (res->message[0] != '\0')
		return res->message;
	return io_uring_perm_reason_str(res->reason);
}

int io_uring_perm_result_write_fd(const struct io_uring_perm_result *res, int fd)
{
	const char *msg;
	size_t len;

	if (!res || fd < 0)
		return -EINVAL;
	msg = io_uring_perm_result_message(res);
	len = perm_strlen(msg);
	while (len) {
		int n = __sys_write(fd, msg, len);

		if (n <= 0)
			return n < 0 ? n : -EIO;
		msg += n;
		len -= (size_t) n;
	}
	return __sys_write(fd, "\n", 1) < 0 ? -EIO : 0;
}

void io_uring_perm_default_logger(const struct io_uring_perm_result *res,
				  void *priv)
{
	(void) priv;
	io_uring_perm_result_write_fd(res, 2);
}

/* ------------------------------------------------------------------ */
/* Message formatting                                                  */
/* ------------------------------------------------------------------ */

static void perm_format_message(struct io_uring_perm_result *r,
			       const struct io_uring_perm_request *req,
			       enum io_uring_perm_op op,
			       enum io_uring_perm_reason reason,
			       unsigned rule_index, int sys_errno)
{
	r->message[0] = '\0';

	msg_append(r, r->decision == IO_URING_PERM_ALLOW ? "allow: " : "deny: ");
	msg_append(r, "reason=");
	msg_append(r, io_uring_perm_reason_str(reason));
	msg_append(r, " op=");
	msg_append(r, io_uring_perm_op_str(op));
	if (req && req->target.path) {
		msg_append(r, " target=\"");
		msg_append(r, req->target.path);
		msg_append(r, "\"");
	}
	if (req) {
		msg_append(r, " id=");
		msg_append_u64(r, req->id);
		if (req->user_data) {
			msg_append(r, " user_data=");
			msg_append_u64(r, req->user_data);
		}
		if (req->note) {
			msg_append(r, " note=\"");
			msg_append(r, req->note);
			msg_append(r, "\"");
		}
	}
	if (rule_index != UINT32_MAX) {
		msg_append(r, " rule=");
		msg_append_u64(r, rule_index);
	}
	if (sys_errno) {
		msg_append(r, " errno=");
		msg_append_u64(r, (uint64_t) (unsigned int) sys_errno);
	}
	if (reason == IO_URING_PERM_REASON_TARGET_REPLACED && req) {
		msg_append(r, " expected_ino=");
		msg_append_u64(r, req->target.ino);
		msg_append(r, " current_ino=");
		msg_append_u64(r, r->cur_ino);
	}
}

/* ------------------------------------------------------------------ */
/* Rule matching and the core Request->Target->Op->Result flow         */
/* ------------------------------------------------------------------ */

static int perm_path_matches(const struct io_uring_perm_rule *rule,
			    const char *path)
{
	size_t plen = rule->path_len;
	size_t tlen;

	if (!rule->path)
		return 1;
	if (!path)
		return 0;
	if (plen == 0)
		plen = perm_strlen(rule->path);
	tlen = perm_strlen(path);

	if (rule->flags & IO_URING_PERM_RULE_PREFIX) {
		if (tlen < plen)
			return 0;
		return memcmp(rule->path, path, plen) == 0;
	}
	return tlen == plen && memcmp(rule->path, path, plen) == 0;
}

static int perm_rule_matches(const struct io_uring_perm_rule *rule,
			    const struct io_uring_perm_request *req,
			    enum io_uring_perm_op op)
{
	if (rule->op_mask != 0) {
		if ((unsigned) op >= 64 ||
		    !(rule->op_mask & (1ULL << (unsigned) op)))
			return 0;
	}
	if (!perm_path_matches(rule, req->target.path))
		return 0;
	if (rule->flags & IO_URING_PERM_RULE_IDENTITY) {
		const struct io_uring_perm_target *t = &req->target;

		if (!(t->flags & IO_URING_PERM_TARGET_IDENTITY))
			return 0;
		if (rule->dev != t->dev || rule->ino != t->ino)
			return 0;
	}
	return 1;
}

static int perm_reason_errno(enum io_uring_perm_reason reason)
{
	switch (reason) {
	case IO_URING_PERM_REASON_OK:
		return 0;
	case IO_URING_PERM_REASON_TARGET_MISSING:
		return -ENOENT;
	case IO_URING_PERM_REASON_TARGET_ACCESS:
		return -EACCES;
	case IO_URING_PERM_REASON_SQ_FULL:
		return -ENOSPC;
	case IO_URING_PERM_REASON_BAD_REQUEST:
	case IO_URING_PERM_REASON_INTERNAL:
		return -EINVAL;
	case IO_URING_PERM_REASON_OP_UNKNOWN:
	case IO_URING_PERM_REASON_NO_RULE:
	case IO_URING_PERM_REASON_RULE_DENY:
	case IO_URING_PERM_REASON_TARGET_REPLACED:
	case IO_URING_PERM_REASON_TARGET_MISMATCH:
	case IO_URING_PERM_REASON_DUPLICATE:
	default:
		return -EPERM;
	}
}

enum io_uring_perm_decision
io_uring_perm_check(struct io_uring_perm_policy *pol,
		    const struct io_uring_perm_request *req,
		    struct io_uring_perm_result *res)
{
	struct io_uring_perm_result r;
	enum io_uring_perm_op op;
	enum io_uring_perm_decision decision;
	enum io_uring_perm_reason reason = IO_URING_PERM_REASON_OK;
	unsigned int rule_index = UINT32_MAX;
	int sys_errno = 0;
	uint64_t key = 0;

	memset(&r, 0, sizeof(r));
	r.target_fd = -1;

	if (!pol || !req || !res) {
		if (res) {
			memset(res, 0, sizeof(*res));
			res->target_fd = -1;
			res->decision = IO_URING_PERM_DENY;
			res->reason = IO_URING_PERM_REASON_BAD_REQUEST;
			perm_format_message(res, req ? req : NULL,
					   IO_URING_PERM_OP_UNKNOWN,
					   IO_URING_PERM_REASON_BAD_REQUEST,
					   UINT32_MAX, 0);
		}
		return IO_URING_PERM_DENY;
	}

	pol->stats.checks++;

	r.request_id = req->id;
	r.user_data = req->user_data;
	r.target_path = req->target.path;

	/* Stage: Operation type.  Explicit class wins; otherwise derive it
	 * from the raw io_uring opcode.  Unknown operations fail closed. */
	op = req->op;
	if ((unsigned) op >= IO_URING_PERM_OP_NR)
		op = IO_URING_PERM_OP_UNKNOWN;
	if (op == IO_URING_PERM_OP_UNKNOWN && req->opcode >= 0)
		op = io_uring_perm_op_from_opcode(req->opcode);
	r.op = op;

	if (op == IO_URING_PERM_OP_UNKNOWN) {
		decision = IO_URING_PERM_DENY;
		reason = IO_URING_PERM_REASON_OP_UNKNOWN;
		goto out;
	}

	/* Stage: Target inspection.  Fresh stat detects deletion and, with a
	 * captured identity snapshot, concurrent replacement. */
	if (req->flags & IO_URING_PERM_F_VERIFY_TARGET) {
		int rc = perm_inspect_target(&req->target, &r);

		if (rc < 0) {
			sys_errno = -rc;
			if (sys_errno == ENOENT || sys_errno == ENOTDIR)
				reason = IO_URING_PERM_REASON_TARGET_MISSING;
			else if (sys_errno == EACCES || sys_errno == EPERM)
				reason = IO_URING_PERM_REASON_TARGET_ACCESS;
			else
				reason = IO_URING_PERM_REASON_TARGET_MISMATCH;
			decision = IO_URING_PERM_DENY;
			goto out;
		}
		if ((req->target.flags & IO_URING_PERM_TARGET_IDENTITY) &&
		    (req->target.dev != 0 || req->target.ino != 0) &&
		    (r.cur_dev != req->target.dev ||
		     r.cur_ino != req->target.ino)) {
			reason = IO_URING_PERM_REASON_TARGET_REPLACED;
			decision = IO_URING_PERM_DENY;
			goto out;
		}
	}

	/* Stage: policy evaluation against Target + Operation. */
	decision = pol->default_decision;
	for (unsigned int i = 0; i < pol->nr_rules; i++) {
		const struct io_uring_perm_rule *rule = &pol->rules[i];

		if (!perm_rule_matches(rule, req, op))
			continue;
		rule_index = i;
		decision = rule->decision;
		reason = (decision == IO_URING_PERM_DENY) ?
			 IO_URING_PERM_REASON_RULE_DENY :
			 IO_URING_PERM_REASON_OK;
		break;
	}
	if (rule_index == UINT32_MAX && decision == IO_URING_PERM_DENY)
		reason = IO_URING_PERM_REASON_NO_RULE;

	if (decision == IO_URING_PERM_DENY)
		goto out;

	/* Stage: duplicate guard for admitted requests. */
	if (!(req->flags & IO_URING_PERM_F_NO_DEDUP)) {
		int claim;

		key = perm_request_key(req);
		r.dedup_key = key;
		claim = perm_dedup_claim(&pol->dedup, key);
		if (claim == 1) {
			decision = IO_URING_PERM_DENY;
			reason = IO_URING_PERM_REASON_DUPLICATE;
			pol->stats.duplicates++;
			goto out;
		}
		if (claim < 0) {
			decision = IO_URING_PERM_DENY;
			reason = IO_URING_PERM_REASON_INTERNAL;
			sys_errno = -claim;
			goto out;
		}
	}

	decision = IO_URING_PERM_ALLOW;
	reason = IO_URING_PERM_REASON_OK;

out:
	r.decision = decision;
	r.reason = reason;
	r.sys_errno = sys_errno;
	r.rule_index = rule_index;
	perm_format_message(&r, req, op, reason, rule_index, sys_errno);

	if (decision == IO_URING_PERM_ALLOW)
		pol->stats.allowed++;
	else
		pol->stats.denied++;

	perm_copy(res, &r, sizeof(*res));
	return decision;
}

enum io_uring_perm_decision
io_uring_perm_check_report(struct io_uring_perm_policy *pol,
			   const struct io_uring_perm_request *req,
			   struct io_uring_perm_result *res)
{
	enum io_uring_perm_decision decision;
	struct io_uring_perm_result tmp;

	if (!res)
		res = &tmp;
	decision = io_uring_perm_check(pol, req, res);
	if (decision == IO_URING_PERM_DENY && pol && pol->logger)
		pol->logger(res, pol->logger_priv);
	return decision;
}

/* ------------------------------------------------------------------ */
/* Ring integration: validate before enqueue                           */
/* ------------------------------------------------------------------ */

struct io_uring_perm_ticket {
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct io_uring_sqe *sqe;
	unsigned int saved_tail;
	uint64_t dedup_key;
	int pinned_fd;
	int done;
};

static void perm_copy_result(struct io_uring_perm_result *dst,
			    const struct io_uring_perm_result *src)
{
	if (dst)
		perm_copy(dst, src, sizeof(*dst));
}

io_uring_perm_ticket *io_uring_perm_begin(struct io_uring *ring,
					  struct io_uring_perm_policy *pol,
					  const struct io_uring_perm_request *req,
					  struct io_uring_perm_result *res)
{
	struct io_uring_perm_ticket *tk;
	struct io_uring_perm_request effective;
	enum io_uring_perm_decision decision;

	if (!ring || !pol || !req) {
		if (res) {
			memset(res, 0, sizeof(*res));
			res->target_fd = -1;
			res->decision = IO_URING_PERM_DENY;
			res->reason = IO_URING_PERM_REASON_BAD_REQUEST;
			perm_format_message(res, req ? req : NULL,
					   IO_URING_PERM_OP_UNKNOWN,
					   IO_URING_PERM_REASON_BAD_REQUEST,
					   UINT32_MAX, 0);
		}
		return NULL;
	}

	tk = malloc(sizeof(*tk));
	if (!tk) {
		if (res) {
			memset(res, 0, sizeof(*res));
			res->target_fd = -1;
			res->decision = IO_URING_PERM_DENY;
			res->reason = IO_URING_PERM_REASON_INTERNAL;
			perm_format_message(res, req, req->op,
					   IO_URING_PERM_REASON_INTERNAL,
					   UINT32_MAX, ENOMEM);
		}
		return NULL;
	}
	memset(tk, 0, sizeof(*tk));
	tk->pol = pol;
	tk->pinned_fd = -1;

	/* Ring submissions always get a fresh target gate, even if the caller
	 * did not set IO_URING_PERM_F_VERIFY_TARGET. */
	perm_copy(&effective, req, sizeof(effective));
	effective.flags |= IO_URING_PERM_F_VERIFY_TARGET;
	perm_copy(&tk->req, req, sizeof(tk->req));

	decision = io_uring_perm_check(pol, &effective, &tk->res);
	perm_copy_result(res, &tk->res);
	if (decision == IO_URING_PERM_DENY) {
		if (pol->logger)
			pol->logger(&tk->res, pol->logger_priv);
		free(tk);
		return NULL;
	}
	tk->dedup_key = tk->res.dedup_key;

	/* Optional fd pinning: bind the SQE to the verified inode. */
	if ((req->flags & IO_URING_PERM_F_PIN_FD) && req->target.path &&
	    req->target.fd < 0) {
		int oflags = O_CLOEXEC;
		int fd;

		if (req->op == IO_URING_PERM_OP_WRITE ||
		    (req->op == IO_URING_PERM_OP_UNKNOWN &&
		     io_uring_perm_op_from_opcode(req->opcode) ==
		     IO_URING_PERM_OP_WRITE))
			oflags |= O_RDWR;
		else
			oflags |= O_RDONLY;

		fd = __sys_open(req->target.path, oflags, 0);
		if (fd < 0) {
			int err = -fd;

			tk->res.decision = IO_URING_PERM_DENY;
			tk->res.sys_errno = err;
			if (err == ENOENT || err == ENOTDIR)
				tk->res.reason = IO_URING_PERM_REASON_TARGET_MISSING;
			else if (err == EACCES || err == EPERM)
				tk->res.reason = IO_URING_PERM_REASON_TARGET_ACCESS;
			else
				tk->res.reason = IO_URING_PERM_REASON_TARGET_MISMATCH;
			perm_format_message(&tk->res, req, tk->res.op,
					   tk->res.reason, tk->res.rule_index, err);
			perm_copy_result(res, &tk->res);
			if (pol->logger)
				pol->logger(&tk->res, pol->logger_priv);
			if (!(req->flags & IO_URING_PERM_F_NO_DEDUP) &&
			    tk->dedup_key)
				perm_dedup_release(&pol->dedup, tk->dedup_key);
			free(tk);
			return NULL;
		}
		tk->pinned_fd = fd;
		tk->res.target_fd = fd;
		perm_copy_result(res, &tk->res);
	}

	/* Validation passed: only now reserve an SQE slot. */
	tk->saved_tail = ring->sq.sqe_tail;
	tk->sqe = io_uring_get_sqe(ring);
	if (!tk->sqe) {
		tk->res.decision = IO_URING_PERM_DENY;
		tk->res.reason = IO_URING_PERM_REASON_SQ_FULL;
		perm_format_message(&tk->res, req, tk->res.op,
				   IO_URING_PERM_REASON_SQ_FULL,
				   tk->res.rule_index, 0);
		perm_copy_result(res, &tk->res);
		if (pol->logger)
			pol->logger(&tk->res, pol->logger_priv);
		if (!(req->flags & IO_URING_PERM_F_NO_DEDUP) && tk->dedup_key)
			perm_dedup_release(&pol->dedup, tk->dedup_key);
		if (tk->pinned_fd >= 0)
			__sys_close(tk->pinned_fd);
		free(tk);
		return NULL;
	}

	return tk;
}

struct io_uring_sqe *io_uring_perm_ticket_sqe(io_uring_perm_ticket *tk)
{
	return tk ? tk->sqe : NULL;
}

struct io_uring_perm_result *io_uring_perm_ticket_result(
	io_uring_perm_ticket *tk)
{
	return tk ? &tk->res : NULL;
}

int io_uring_perm_ticket_target_fd(io_uring_perm_ticket *tk)
{
	return tk ? tk->pinned_fd : -1;
}

/*
 * Last-moment target gate immediately before the SQ tail is flushed.  This
 * closes the window between validation and enqueue for path replacement
 * and deletion.
 */
static int perm_ticket_final_gate(struct io_uring_perm_ticket *tk)
{
	const struct io_uring_perm_request *req = &tk->req;
	struct stat st;
	int rc;

	rc = perm_stat_target(&req->target, &st);
	if (rc < 0) {
		int err = -rc;

		tk->res.sys_errno = err;
		tk->res.cur_dev = 0;
		tk->res.cur_ino = 0;
		if (err == ENOENT || err == ENOTDIR)
			tk->res.reason = IO_URING_PERM_REASON_TARGET_MISSING;
		else if (err == EACCES || err == EPERM)
			tk->res.reason = IO_URING_PERM_REASON_TARGET_ACCESS;
		else
			tk->res.reason = IO_URING_PERM_REASON_TARGET_MISMATCH;
		tk->res.decision = IO_URING_PERM_DENY;
		perm_format_message(&tk->res, req, tk->res.op,
				   tk->res.reason, tk->res.rule_index, err);
		return rc;
	}

	tk->res.cur_dev = st.st_dev;
	tk->res.cur_ino = st.st_ino;
	if ((req->target.flags & IO_URING_PERM_TARGET_IDENTITY) &&
	    (req->target.dev != 0 || req->target.ino != 0) &&
	    (st.st_dev != req->target.dev || st.st_ino != req->target.ino)) {
		tk->res.reason = IO_URING_PERM_REASON_TARGET_REPLACED;
		tk->res.decision = IO_URING_PERM_DENY;
		perm_format_message(&tk->res, req, tk->res.op,
				   tk->res.reason, tk->res.rule_index, 0);
		return -EPERM;
	}
	return 0;
}

int io_uring_perm_commit(struct io_uring *ring, io_uring_perm_ticket *tk)
{
	int ret;

	if (!ring || !tk)
		return -EINVAL;
	if (tk->done)
		return -EALREADY;

	if (perm_ticket_final_gate(tk) < 0) {
		/* Not enqueued: roll the reserved SQE slot back. */
		ring->sq.sqe_tail = tk->saved_tail;
		if (!(tk->req.flags & IO_URING_PERM_F_NO_DEDUP) &&
		    tk->dedup_key)
			perm_dedup_release(&tk->pol->dedup, tk->dedup_key);
		if (tk->pol->logger)
			tk->pol->logger(&tk->res, tk->pol->logger_priv);
		tk->done = 1;
		return perm_reason_errno(tk->res.reason);
	}

	ret = io_uring_submit(ring);
	tk->done = 1;
	return ret;
}

int io_uring_perm_cancel(struct io_uring *ring, io_uring_perm_ticket *tk)
{
	if (!tk)
		return -EINVAL;
	if (ring && !tk->done)
		ring->sq.sqe_tail = tk->saved_tail;
	if (!tk->done && !(tk->req.flags & IO_URING_PERM_F_NO_DEDUP) &&
	    tk->dedup_key)
		perm_dedup_release(&tk->pol->dedup, tk->dedup_key);
	tk->done = 1;
	return 0;
}

void io_uring_perm_ticket_free(io_uring_perm_ticket *tk)
{
	if (!tk)
		return;
	if (tk->pinned_fd >= 0)
		__sys_close(tk->pinned_fd);
	free(tk);
}

int io_uring_perm_submit(struct io_uring *ring,
			 struct io_uring_perm_policy *pol,
			 const struct io_uring_perm_request *req,
			 io_uring_perm_prep_fn prep, void *prep_arg,
			 struct io_uring_perm_result *res)
{
	struct io_uring_perm_result local;
	struct io_uring_perm_result *out = res ? res : &local;
	io_uring_perm_ticket *tk;
	int target_fd;
	int ret;

	tk = io_uring_perm_begin(ring, pol, req, out);
	if (!tk)
		return perm_reason_errno(out->reason);

	target_fd = tk->pinned_fd >= 0 ? tk->pinned_fd : req->target.fd;
	ret = prep ? prep(tk->sqe, target_fd, prep_arg) : 0;
	if (ret < 0) {
		io_uring_perm_cancel(ring, tk);
		io_uring_perm_ticket_free(tk);
		return ret;
	}

	ret = io_uring_perm_commit(ring, tk);
	perm_copy_result(out, &tk->res);
	io_uring_perm_ticket_free(tk);
	return ret;
}
