/* SPDX-License-Identifier: MIT */
/*
 * liburing/perm.h - pre-submission permission validation for io_uring.
 *
 * The permission flow is explicitly structured as
 *
 *     Request  ->  Target (file)  ->  Operation type  ->  Validation result
 *
 * and every ring-facing entry point runs io_uring_perm_check() *before* an
 * SQE slot is reserved or the submission tail is advanced.  A rejected
 * request never reaches the submission queue and its reason is available
 * both as a machine-readable code and as a human-readable message.
 *
 * The core engine (io_uring_perm_check()) is pure: it performs in-memory
 * policy matching, duplicate tracking and optional target inspection.  It
 * does not touch an io_uring ring and is therefore cheap enough for the
 * 100k-submission validation budget.
 */
#ifndef LIBURING_PERM_H
#define LIBURING_PERM_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <stdio.h>

#include "liburing/io_uring.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Coarse operation classes that policy rules match on.  They are deliberately
 * coarser than the io_uring opcode space; use io_uring_perm_op_from_opcode()
 * to map a prepared SQE opcode to one of these classes.
 */
enum io_uring_perm_op {
	IO_URING_PERM_OP_UNKNOWN = 0,
	IO_URING_PERM_OP_READ,
	IO_URING_PERM_OP_WRITE,
	IO_URING_PERM_OP_FSYNC,
	IO_URING_PERM_OP_OPEN,
	IO_URING_PERM_OP_CLOSE,
	IO_URING_PERM_OP_UNLINK,
	IO_URING_PERM_OP_RENAME,
	IO_URING_PERM_OP_STAT,
	IO_URING_PERM_OP_ACCEPT,
	IO_URING_PERM_OP_CONNECT,
	IO_URING_PERM_OP_SEND,
	IO_URING_PERM_OP_RECV,
	IO_URING_PERM_OP_POLL,
	IO_URING_PERM_OP_NOP,
	IO_URING_PERM_OP_OTHER,
	IO_URING_PERM_OP_NR
};

/*
 * Map an io_uring opcode (enum io_uring_op value) to a permission operation
 * class.  Opcodes that this build does not know about, including out-of-range
 * values, map to IO_URING_PERM_OP_UNKNOWN and are rejected by the checker.
 */
enum io_uring_perm_op io_uring_perm_op_from_opcode(int opcode);

/* Stable short name for an operation class, e.g. "WRITE". */
const char *io_uring_perm_op_str(enum io_uring_perm_op op);

/*
 * Authorization decision.  DENY is zero so that zero-initialized result
 * storage fails closed.
 */
enum io_uring_perm_decision {
	IO_URING_PERM_DENY = 0,
	IO_URING_PERM_ALLOW = 1
};

/* Machine-readable outcome of a validation run. */
enum io_uring_perm_reason {
	IO_URING_PERM_REASON_OK = 0,
	/* Request/policy/result pointer was invalid. */
	IO_URING_PERM_REASON_BAD_REQUEST,
	/* Operation type is missing or not recognized. */
	IO_URING_PERM_REASON_OP_UNKNOWN,
	/* No rule matched and the policy default is deny. */
	IO_URING_PERM_REASON_NO_RULE,
	/* A matching rule explicitly denies the request. */
	IO_URING_PERM_REASON_RULE_DENY,
	/* Target path does not exist (file was deleted). */
	IO_URING_PERM_REASON_TARGET_MISSING,
	/* Target inspection failed with EACCES/EPERM. */
	IO_URING_PERM_REASON_TARGET_ACCESS,
	/* Target identity changed against the captured snapshot
	 * (the target was concurrently replaced). */
	IO_URING_PERM_REASON_TARGET_REPLACED,
	/* Target identity could not be verified or the pinned fd and
	 * path disagree. */
	IO_URING_PERM_REASON_TARGET_MISMATCH,
	/* The same request id / fingerprint was already admitted. */
	IO_URING_PERM_REASON_DUPLICATE,
	/* No free SQE slot was available. */
	IO_URING_PERM_REASON_SQ_FULL,
	/* Allocation or other internal failure. */
	IO_URING_PERM_REASON_INTERNAL,
	IO_URING_PERM_REASON_NR
};

/* Stable code name for a reason, e.g. "TARGET_REPLACED". */
const char *io_uring_perm_reason_str(enum io_uring_perm_reason reason);

/*
 * A target is the file a request operates on.  Either @path or @fd is used;
 * @dev/@ino/@mode carry an identity snapshot captured with
 * io_uring_perm_resolve_target() or supplied by the caller.
 */
#define IO_URING_PERM_TARGET_PATH	(1u << 0)	/* path is valid */
#define IO_URING_PERM_TARGET_FD		(1u << 1)	/* fd is valid */
#define IO_URING_PERM_TARGET_IDENTITY	(1u << 2)	/* dev/ino snapshot valid */

struct io_uring_perm_target {
	const char *path;	/* target pathname, borrowed by the caller */
	int fd;			/* open target fd, -1 when unused */
	unsigned int flags;	/* IO_URING_PERM_TARGET_* */
	dev_t dev;		/* captured / expected device id */
	ino_t ino;		/* captured / expected inode number */
	mode_t mode;		/* captured file mode */
};

/*
 * Resolve the current identity of @t.  When @t->fd is >= 0 (or
 * IO_URING_PERM_TARGET_FD is set) fstat() is used on the fd, otherwise
 * fstatat(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) is used.  On success the
 * dev/ino/mode fields are filled and 0 is returned; on failure the negative
 * errno is returned.
 */
int io_uring_perm_resolve_target(struct io_uring_perm_target *t);

/* Return nonzero when both targets carry identity and dev/ino are equal. */
int io_uring_perm_target_identity_equal(const struct io_uring_perm_target *a,
				       const struct io_uring_perm_target *b);

/*
 * A permission request: the "Request" stage of the flow.  All borrowed
 * pointers (notably target.path and note) must stay valid until the
 * validation/submission call returns (or until io_uring_perm_ticket_free()
 * for a ticket-based submission).
 */
#define IO_URING_PERM_F_VERIFY_TARGET	(1u << 0)
	/* Perform a fresh stat of the target: detect deletion and, when the
	 * target carries an expected identity snapshot, concurrent replacement. */
#define IO_URING_PERM_F_NO_DEDUP	(1u << 1)
	/* Do not record/check this request in the duplicate tracker. */
#define IO_URING_PERM_F_PIN_FD		(1u << 2)
	/* Ring helpers only: open the path and bind the SQE to the pinned
	 * inode so the operation cannot follow a later path swap. */

struct io_uring_perm_request {
	uint64_t id;			/* stable request id; 0 => content fingerprint */
	uint64_t user_data;		/* echoed into the result and report line */
	struct io_uring_perm_target target;
	enum io_uring_perm_op op;	/* set UNKNOWN to derive from opcode */
	int opcode;			/* io_uring opcode, -1 when unused */
	uint32_t flags;			/* IO_URING_PERM_F_* */
	const char *note;		/* optional caller annotation */
};

/*
 * The "Validation result" stage.  @message is always NUL-terminated and
 * contains a ready-to-print reason description.
 */
#define IO_URING_PERM_MSG_MAX	192

struct io_uring_perm_result {
	enum io_uring_perm_decision decision;
	enum io_uring_perm_reason reason;
	int sys_errno;			/* errno captured from target inspection */
	uint64_t request_id;
	uint64_t user_data;
	uint64_t dedup_key;		/* key used for duplicate tracking */
	enum io_uring_perm_op op;
	const char *target_path;	/* borrowed from the request */
	unsigned int rule_index;	/* matching rule index, (unsigned)-1 if none */
	dev_t cur_dev;			/* identity observed during verification */
	ino_t cur_ino;
	int target_fd;			/* pinned fd owned by a ticket, else -1 */
	char message[IO_URING_PERM_MSG_MAX];
};

/* Return res->message (or the static reason name when empty). */
const char *io_uring_perm_result_message(const struct io_uring_perm_result *res);

/* Write one NUL-free, newline-terminated report line to fd (2 == stderr).
 * Returns 0 on success or a negative errno. */
int io_uring_perm_result_write_fd(const struct io_uring_perm_result *res, int fd);

/* stdio reporter for applications that use FILE * streams. */
static inline void io_uring_perm_result_fprint(const struct io_uring_perm_result *res,
					      FILE *out)
{
	if (!res || !out)
		return;
	fputs(io_uring_perm_result_message(res), out);
	fputc('\n', out);
}

/*
 * A policy is an ordered list of target/op rules plus a default decision and
 * an optional duplicate tracker and rejection logger.  Rules are evaluated
 * in insertion order; the first matching rule decides.
 */
#define IO_URING_PERM_RULE_PREFIX	(1u << 0)	/* path is a prefix pattern */
#define IO_URING_PERM_RULE_IDENTITY	(1u << 1)	/* require rule dev/ino match */

struct io_uring_perm_rule {
	const char *path;		/* pattern; NULL matches any target path */
	size_t path_len;		/* 0 => strlen(path) */
	uint64_t op_mask;		/* bit (1ULL << io_uring_perm_op); 0 = all */
	enum io_uring_perm_decision decision;
	uint32_t flags;			/* IO_URING_PERM_RULE_* */
	dev_t dev;			/* expected device when RULE_IDENTITY */
	ino_t ino;			/* expected inode when RULE_IDENTITY */
};

struct io_uring_perm_policy;

struct io_uring_perm_stats {
	uint64_t checks;		/* io_uring_perm_check calls */
	uint64_t allowed;
	uint64_t denied;
	uint64_t duplicates;
};

/*
 * Create a policy.  A small duplicate tracker and the default stderr logger
 * are installed; use io_uring_perm_policy_dedup_init() to resize the tracker
 * and io_uring_perm_policy_set_logger() to replace/silence the logger.
 */
struct io_uring_perm_policy *io_uring_perm_policy_new(
	enum io_uring_perm_decision default_decision);
void io_uring_perm_policy_free(struct io_uring_perm_policy *pol);

/* Append a rule (the rule struct is copied; path string is borrowed). */
int io_uring_perm_policy_add_rule(struct io_uring_perm_policy *pol,
				 const struct io_uring_perm_rule *rule);
int io_uring_perm_policy_set_default(struct io_uring_perm_policy *pol,
				     enum io_uring_perm_decision decision);

/* (Re)size the duplicate tracker for roughly @capacity distinct request keys. */
int io_uring_perm_policy_dedup_init(struct io_uring_perm_policy *pol,
				   unsigned int capacity);
/* Forget all previously admitted request keys. */
void io_uring_perm_policy_dedup_clear(struct io_uring_perm_policy *pol);

void io_uring_perm_policy_stats(const struct io_uring_perm_policy *pol,
			       struct io_uring_perm_stats *stats);

/* Rejection reporter callback.  Called for every DENY produced by the
 * report/ring entry points (never by the pure io_uring_perm_check()). */
typedef void (*io_uring_perm_log_fn)(const struct io_uring_perm_result *res,
				    void *priv);
void io_uring_perm_policy_set_logger(struct io_uring_perm_policy *pol,
				    io_uring_perm_log_fn logger, void *priv);

/* Built-in logger: io_uring_perm_result_write_fd(res, 2). */
void io_uring_perm_default_logger(const struct io_uring_perm_result *res,
				  void *priv);

/*
 * The core flow: Request -> Target -> Operation -> Validation result.
 *
 * This never enqueues anything.  @res is always filled on a valid call.
 * On ALLOW with duplicate tracking enabled the request key is claimed, so a
 * subsequent identical request is reported as IO_URING_PERM_REASON_DUPLICATE.
 * Returns the decision.
 */
enum io_uring_perm_decision
io_uring_perm_check(struct io_uring_perm_policy *pol,
		    const struct io_uring_perm_request *req,
		    struct io_uring_perm_result *res);

/* io_uring_perm_check() plus invoking the policy logger on DENY. */
enum io_uring_perm_decision
io_uring_perm_check_report(struct io_uring_perm_policy *pol,
			   const struct io_uring_perm_request *req,
			   struct io_uring_perm_result *res);

/*
 * Ring integration.  These types refer to the public liburing ring and SQE
 * definitions from <liburing.h> / <liburing/io_uring.h>.
 */
struct io_uring;
struct io_uring_sqe;

/*
 * Callback used by io_uring_perm_submit() to fill the validated SQE.
 * @target_fd is the pinned fd when IO_URING_PERM_F_PIN_FD was set, otherwise
 * the request's target fd (or -1).  Returning a negative value aborts the
 * submission without enqueueing.
 */
typedef int (*io_uring_perm_prep_fn)(struct io_uring_sqe *sqe, int target_fd,
				    void *arg);

/*
 * One-shot checked submission implementing the strict ordering
 *
 *   validate (Request/Target/Operation/Result) -> reserve SQE -> prep ->
 *   final target gate -> io_uring_submit() (enqueue)
 *
 * The validation runs before io_uring_get_sqe(); on denial no SQE slot is
 * consumed and the rejection reason is reported through the policy logger
 * and returned in @res.  Returns the number of SQEs submitted (1) on
 * success or a negative errno on rejection/failure.
 */
int io_uring_perm_submit(struct io_uring *ring,
			 struct io_uring_perm_policy *pol,
			 const struct io_uring_perm_request *req,
			 io_uring_perm_prep_fn prep, void *prep_arg,
			 struct io_uring_perm_result *res);

/*
 * Explicit two-phase ticket for callers that need to prepare the SQE
 * themselves.  io_uring_perm_begin() runs the check and only returns a ticket
 * (with ticket->sqe ready to fill) on ALLOW; on DENY it returns NULL and
 * fills @res with the reason.  After preparing the SQE, call
 * io_uring_perm_commit() for the final pre-enqueue gate and submission.
 * io_uring_perm_cancel() rolls the reserved slot back without submitting.
 * Every ticket must be released with io_uring_perm_ticket_free().
 */
typedef struct io_uring_perm_ticket io_uring_perm_ticket;

io_uring_perm_ticket *io_uring_perm_begin(struct io_uring *ring,
					  struct io_uring_perm_policy *pol,
					  const struct io_uring_perm_request *req,
					  struct io_uring_perm_result *res);
struct io_uring_sqe *io_uring_perm_ticket_sqe(io_uring_perm_ticket *tk);
struct io_uring_perm_result *io_uring_perm_ticket_result(
	io_uring_perm_ticket *tk);
int io_uring_perm_ticket_target_fd(io_uring_perm_ticket *tk);

/* Final gate + io_uring_submit().  Returns submitted count or negative errno;
 * on a late rejection the reserved SQE slot is rolled back and the ticket
 * result holds the reason. */
int io_uring_perm_commit(struct io_uring *ring, io_uring_perm_ticket *tk);

/* Roll back a begun ticket without enqueueing. */
int io_uring_perm_cancel(struct io_uring *ring, io_uring_perm_ticket *tk);

/* Release a ticket and any pinned target fd. */
void io_uring_perm_ticket_free(io_uring_perm_ticket *tk);

#ifdef __cplusplus
}
#endif

#endif /* LIBURING_PERM_H */
