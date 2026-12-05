/* SPDX-License-Identifier: MIT */
/*
 * Description: Pre-submission permission validation for liburing.
 *
 * Exercises the Request -> Target -> Operation -> Result flow and covers:
 *   - policy allow/deny matching by target path and operation type
 *   - unknown operation types are rejected
 *   - deleted targets (ENOENT) are rejected
 *   - targets concurrently replaced (identity drift) are rejected
 *   - duplicate submission of the same request is rejected
 *   - rejection reasons are emitted (logger callback and fd report)
 *   - validation runs before enqueue (denied submits leave the ring empty)
 *   - 100k validations stay within the 200 ms budget
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "liburing.h"
#include "liburing/perm.h"

static int failures;
static int ring_skip;

static void check(int cond, const char *what)
{
	if (cond) {
		printf("ok - %s\n", what);
	} else {
		printf("FAIL - %s (errno=%d %s)\n", what, errno,
		       strerror(errno));
		failures++;
	}
}

static double now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double) ts.tv_sec * 1000.0 + (double) ts.tv_nsec / 1.0e6;
}

/* Timing thresholds only apply to optimized, non-sanitized builds:
 * AddressSanitizer/UBSan instrumentation inflates the measured cost. */
static int running_under_sanitizer(void)
{
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || \
	defined(__SANITIZE_UNDEFINED__)
	return 1;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
	__has_feature(undefined_behavior_sanitizer)
	return 1;
#else
	return 0;
#endif
#else
	return 0;
#endif
}

/*
 * Create a private temp directory, trying TMPDIR, /tmp, $HOME and /home/dev
 * in turn so the test still works when the shared /tmp filesystem is full.
 */
static int make_tmp_dir(char *out, size_t len)
{
	const char *env_tmp = getenv("TMPDIR");
	const char *home = getenv("HOME");
	const char *candidates[4];
	int ncan = 0;
	int i;
	int fd;

	if (env_tmp && *env_tmp)
		candidates[ncan++] = env_tmp;
	candidates[ncan++] = "/tmp";
	if (home && *home)
		candidates[ncan++] = home;
	candidates[ncan++] = "/home/dev";

	for (i = 0; i < ncan; i++) {
		char templ[512];
		char probe[600];

		if (snprintf(templ, sizeof(templ), "%s/perm-check-XXXXXX",
			     candidates[i]) >= (int) sizeof(templ))
			continue;
		if (!mkdtemp(templ))
			continue;
		/* Probe real writability: a full tmpfs may allow mkdir but
		 * reject file writes with ENOSPC. */
		if (snprintf(probe, sizeof(probe), "%s/probe", templ) >=
		    (int) sizeof(probe))
			goto next_candidate;
		fd = open(probe, O_CREAT | O_WRONLY | O_TRUNC, 0600);
		if (fd < 0 || write(fd, "x", 1) != 1) {
			if (fd >= 0)
				close(fd);
			unlink(probe);
			rmdir(templ);
			continue;
		}
		close(fd);
		unlink(probe);
		if (snprintf(out, len, "%s", templ) >= (int) len) {
			rmdir(templ);
			return -1;
		}
		return 0;
	next_candidate:
		rmdir(templ);
	}
	return -1;
}

static int make_temp_path(char *buf, size_t len, const char *name)
{
	char dir[512];
	int n;

	if (make_tmp_dir(dir, sizeof(dir)) != 0)
		return -1;
	n = snprintf(buf, len, "%s/%s", dir, name);
	if (n < 0 || (size_t) n >= len)
		return -1;
	return 0;
}

static int write_file(const char *path, const char *content)
{
	FILE *f = fopen(path, "wb");

	if (!f)
		return -1;
	if (content && *content) {
		size_t len = strlen(content);
		if (fwrite(content, 1, len, f) != len) {
			fclose(f);
			return -1;
		}
	}
	if (fclose(f) != 0)
		return -1;
	return 0;
}

static int path_exists(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0;
}

/* Capturing rejection logger. */
struct capture_log {
	int count;
	char last[512];
	enum io_uring_perm_reason last_reason;
};

static void capture_logger(const struct io_uring_perm_result *res, void *priv)
{
	struct capture_log *cap = priv;

	cap->count++;
	cap->last_reason = res->reason;
	snprintf(cap->last, sizeof(cap->last), "%s",
		 io_uring_perm_result_message(res));
}

struct read_arg {
	char *buf;
	size_t len;
};

static int prep_read_cb(struct io_uring_sqe *sqe, int target_fd, void *arg)
{
	struct read_arg *ra = arg;

	if (target_fd < 0)
		return -EBADF;
	io_uring_prep_read(sqe, target_fd, ra->buf, (unsigned) ra->len, 0);
	return 0;
}

static void test_naming_and_opmap(void)
{
	check(strcmp(io_uring_perm_reason_str(IO_URING_PERM_REASON_OK),
		     "OK") == 0, "reason name OK");
	check(strcmp(io_uring_perm_reason_str(
			     IO_URING_PERM_REASON_TARGET_REPLACED),
		     "TARGET_REPLACED") == 0, "reason name TARGET_REPLACED");
	check(strcmp(io_uring_perm_op_str(IO_URING_PERM_OP_WRITE),
		     "WRITE") == 0, "op name WRITE");

	check(io_uring_perm_op_from_opcode(IORING_OP_READ) ==
	      IO_URING_PERM_OP_READ, "opcode READ maps to READ");
	check(io_uring_perm_op_from_opcode(IORING_OP_READV) ==
	      IO_URING_PERM_OP_READ, "opcode READV maps to READ");
	check(io_uring_perm_op_from_opcode(IORING_OP_WRITE) ==
	      IO_URING_PERM_OP_WRITE, "opcode WRITE maps to WRITE");
	check(io_uring_perm_op_from_opcode(IORING_OP_OPENAT2) ==
	      IO_URING_PERM_OP_OPEN, "opcode OPENAT2 maps to OPEN");
	check(io_uring_perm_op_from_opcode(IORING_OP_UNLINKAT) ==
	      IO_URING_PERM_OP_UNLINK, "opcode UNLINKAT maps to UNLINK");
	check(io_uring_perm_op_from_opcode(IORING_OP_STATX) ==
	      IO_URING_PERM_OP_STAT, "opcode STATX maps to STAT");
	check(io_uring_perm_op_from_opcode(IORING_OP_FALLOCATE) ==
	      IO_URING_PERM_OP_OTHER, "known unmapped opcode maps to OTHER");
	check(io_uring_perm_op_from_opcode(IORING_OP_LAST) ==
	      IO_URING_PERM_OP_UNKNOWN, "IORING_OP_LAST maps to UNKNOWN");
	check(io_uring_perm_op_from_opcode(99999) ==
	      IO_URING_PERM_OP_UNKNOWN, "out-of-range opcode maps to UNKNOWN");
	check(io_uring_perm_op_from_opcode(-1) ==
	      IO_URING_PERM_OP_UNKNOWN, "negative opcode maps to UNKNOWN");
}

static void test_policy_flow(const char *allowed_path, const char *denied_path)
{
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_rule rule;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	enum io_uring_perm_decision d;

	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	check(pol != NULL, "policy created with default deny");

	memset(&rule, 0, sizeof(rule));
	rule.path = allowed_path;
	rule.op_mask = (1ULL << IO_URING_PERM_OP_READ) |
		       (1ULL << IO_URING_PERM_OP_WRITE);
	rule.decision = IO_URING_PERM_ALLOW;
	check(io_uring_perm_policy_add_rule(pol, &rule) == 0,
	      "allow rule added for target+read/write");

	memset(&req, 0, sizeof(req));
	req.id = 1;
	req.target.path = allowed_path;
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_READ;
	req.flags = IO_URING_PERM_F_NO_DEDUP;

	d = io_uring_perm_check(pol, &req, &res);
	check(d == IO_URING_PERM_ALLOW && res.reason == IO_URING_PERM_REASON_OK,
	      "authorized read on allowed target -> ALLOW");
	check(res.rule_index == 0, "result records matched rule index 0");
	check(strstr(res.message, "allow:") != NULL,
	      "allow result carries output message");

	req.op = IO_URING_PERM_OP_WRITE;
	d = io_uring_perm_check(pol, &req, &res);
	check(d == IO_URING_PERM_ALLOW, "authorized write on allowed target -> ALLOW");

	/* Unknown operation type is rejected even for an allowed target. */
	req.op = IO_URING_PERM_OP_UNKNOWN;
	req.opcode = 99999;
	d = io_uring_perm_check(pol, &req, &res);
	check(d == IO_URING_PERM_DENY &&
	      res.reason == IO_URING_PERM_REASON_OP_UNKNOWN,
	      "unknown operation type -> DENY OP_UNKNOWN");
	check(strstr(res.message, "OP_UNKNOWN") != NULL,
	      "unknown-op rejection reason is output in message");

	/* Target without a matching rule falls through to default deny. */
	req.op = IO_URING_PERM_OP_READ;
	req.opcode = -1;
	req.target.path = denied_path;
	d = io_uring_perm_check(pol, &req, &res);
	check(d == IO_URING_PERM_DENY &&
	      res.reason == IO_URING_PERM_REASON_NO_RULE,
	      "unmatched target under default-deny -> NO_RULE");
	check(strstr(res.message, denied_path) != NULL,
	      "no-rule message names the target path");

	/* Explicit deny rule wins over the default. */
	memset(&rule, 0, sizeof(rule));
	rule.path = denied_path;
	rule.op_mask = 1ULL << IO_URING_PERM_OP_READ;
	rule.decision = IO_URING_PERM_DENY;
	check(io_uring_perm_policy_add_rule(pol, &rule) == 0,
	      "explicit deny rule added");

	d = io_uring_perm_check(pol, &req, &res);
	check(d == IO_URING_PERM_DENY &&
	      res.reason == IO_URING_PERM_REASON_RULE_DENY,
	      "matching deny rule -> RULE_DENY");
	check(res.rule_index == 1, "result records deny rule index 1");
	check(strstr(res.message, "RULE_DENY") != NULL,
	      "rule-deny reason is output in message");

	io_uring_perm_policy_free(pol);
}

/* Boundary: operation type unknown, with reason output via the reporter. */
static void test_unknown_op_report(void)
{
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct capture_log cap;
	int pipefd[2];
	char buf[512];
	ssize_t n;

	pol = io_uring_perm_policy_new(IO_URING_PERM_ALLOW);
	memset(&cap, 0, sizeof(cap));
	io_uring_perm_policy_set_logger(pol, capture_logger, &cap);

	memset(&req, 0, sizeof(req));
	req.id = 10;
	req.target.path = "/some/target/file";
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_UNKNOWN;
	req.opcode = (int) IORING_OP_LAST + 7;

	check(io_uring_perm_check_report(pol, &req, &res) ==
	      IO_URING_PERM_DENY, "check_report denies unknown opcode");
	check(cap.count == 1 && cap.last_reason ==
	      IO_URING_PERM_REASON_OP_UNKNOWN,
	      "rejection logger emitted exactly one OP_UNKNOWN reason");
	check(strstr(cap.last, "OP_UNKNOWN") != NULL,
	      "captured rejection text contains reason code");

	/* The fd reporter writes the reason line verbatim. */
	check(pipe(pipefd) == 0, "pipe for fd report");
	io_uring_perm_result_write_fd(&res, pipefd[1]);
	close(pipefd[1]);
	n = read(pipefd[0], buf, sizeof(buf) - 1);
	if (n > 0)
		buf[n] = '\0';
	close(pipefd[0]);
	check(n > 0 && strstr(buf, "OP_UNKNOWN") != NULL,
	      "fd report contains rejection reason line");

	io_uring_perm_policy_free(pol);
}

/* Boundary: target file has been deleted. */
static void test_deleted_target(const char *tmpdir)
{
	char path[256];
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_rule rule;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct io_uring_perm_target snap;
	struct capture_log cap;

	check(make_temp_path(path, sizeof(path), "deleted.txt") == 0,
	      "create deleted-target path");
	check(write_file(path, "gone soon") == 0, "write target file");

	memset(&snap, 0, sizeof(snap));
	snap.path = path;
	snap.fd = -1;
	check(io_uring_perm_resolve_target(&snap) == 0,
	      "capture target identity before deletion");
	check(snap.ino != 0, "captured inode is nonzero");

	check(unlink(path) == 0, "delete target file");
	check(!path_exists(path), "target no longer exists");

	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	memset(&rule, 0, sizeof(rule));
	rule.path = path;
	rule.op_mask = 1ULL << IO_URING_PERM_OP_READ;
	rule.decision = IO_URING_PERM_ALLOW;
	io_uring_perm_policy_add_rule(pol, &rule);
	memset(&cap, 0, sizeof(cap));
	io_uring_perm_policy_set_logger(pol, capture_logger, &cap);

	memset(&req, 0, sizeof(req));
	req.id = 20;
	req.target = snap;
	req.op = IO_URING_PERM_OP_READ;
	req.flags = IO_URING_PERM_F_VERIFY_TARGET;

	check(io_uring_perm_check_report(pol, &req, &res) ==
	      IO_URING_PERM_DENY, "deleted target -> DENY");
	check(res.reason == IO_URING_PERM_REASON_TARGET_MISSING,
	      "reason is TARGET_MISSING");
	check(res.sys_errno == ENOENT, "underlying errno is ENOENT");
	check(cap.count == 1 && cap.last_reason ==
	      IO_URING_PERM_REASON_TARGET_MISSING,
	      "deleted-target rejection reason emitted via logger");
	check(strstr(res.message, "TARGET_MISSING") != NULL &&
	      strstr(res.message, path) != NULL,
	      "message names missing target and reason");

	io_uring_perm_policy_free(pol);
}

/* Boundary: target is concurrently replaced (path swap / new inode). */
static void test_replaced_target(const char *tmpdir, struct io_uring *ring)
{
	char path[256], oldpath[300];
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_rule rule;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct io_uring_perm_target snap;
	struct stat st1, st2;
	int rc;

	check(make_temp_path(path, sizeof(path), "race.txt") == 0,
	      "create replacement target path");
	snprintf(oldpath, sizeof(oldpath), "%s.old", path);

	check(write_file(path, "version-one") == 0, "write original target");
	memset(&snap, 0, sizeof(snap));
	snap.path = path;
	snap.fd = -1;
	check(io_uring_perm_resolve_target(&snap) == 0,
	      "capture original inode");
	check(stat(path, &st1) == 0, "stat original");

	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	memset(&rule, 0, sizeof(rule));
	rule.path = path;
	rule.op_mask = 1ULL << IO_URING_PERM_OP_READ;
	rule.decision = IO_URING_PERM_ALLOW;
	io_uring_perm_policy_add_rule(pol, &rule);

	memset(&req, 0, sizeof(req));
	req.id = 30;
	req.target = snap;
	req.op = IO_URING_PERM_OP_READ;
	req.flags = IO_URING_PERM_F_VERIFY_TARGET;

	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_ALLOW, "check before replacement allows");

	/* Concurrent-style replacement: move the old inode away and publish
	 * a brand new file at the same path. */
	check(rename(path, oldpath) == 0, "replace step 1: rename old target");
	check(write_file(path, "version-two-completely-different") == 0,
	      "replace step 2: publish new target");
	check(stat(path, &st2) == 0, "stat replacement");
	check(st2.st_ino != st1.st_ino, "replacement has a different inode");

	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_DENY, "check after replacement denies");
	check(res.reason == IO_URING_PERM_REASON_TARGET_REPLACED,
	      "reason is TARGET_REPLACED");
	check(res.cur_ino == st2.st_ino && res.cur_ino != snap.ino,
	      "result records the new inode identity");
	check(strstr(res.message, "TARGET_REPLACED") != NULL &&
	      strstr(res.message, "expected_ino=") != NULL,
	      "replacement message reports identity drift");

	/* End-to-end ticket race: swap between begin() and commit(). */
	if (!ring_skip && ring) {
		char tpath[256];
		struct io_uring_perm_target tsnap;
		struct io_uring_perm_request treq;
		struct io_uring_perm_result tres;
		struct io_uring_perm_policy *tpol;
		io_uring_perm_ticket *tk;
		struct io_uring_sqe *sqe;
		struct io_uring_cqe *cqe;

		tpol = io_uring_perm_policy_new(IO_URING_PERM_ALLOW);
		check(tpol != NULL, "ticket-race policy created");

		check(make_temp_path(tpath, sizeof(tpath), "ticket-race.txt") == 0,
		      "create ticket race target");
		check(write_file(tpath, "ticket-v1") == 0, "write ticket target");
		memset(&tsnap, 0, sizeof(tsnap));
		tsnap.path = tpath;
		tsnap.fd = -1;
		check(io_uring_perm_resolve_target(&tsnap) == 0,
		      "capture ticket target identity");

		memset(&treq, 0, sizeof(treq));
		treq.id = 31;
		treq.target = tsnap;
		treq.op = IO_URING_PERM_OP_NOP;
		treq.opcode = IORING_OP_NOP;
		treq.flags = IO_URING_PERM_F_VERIFY_TARGET;

		tk = io_uring_perm_begin(ring, tpol, &treq, &tres);
		check(tk != NULL && tres.decision == IO_URING_PERM_ALLOW,
		      "ticket begin validates and reserves SQE");
		if (tk) {
			sqe = io_uring_perm_ticket_sqe(tk);
			check(sqe != NULL, "ticket exposes SQE");
			io_uring_prep_nop(sqe);

			/* Swap the target while the ticket is open, before commit. */
			{
				char trold[300];

				snprintf(trold, sizeof(trold), "%s.old", tpath);
				rename(tpath, trold);
				write_file(tpath, "ticket-v2");
			}

			rc = io_uring_perm_commit(ring, tk);
			check(rc < 0, "commit after concurrent replacement rejected");
			check(io_uring_perm_ticket_result(tk)->reason ==
			      IO_URING_PERM_REASON_TARGET_REPLACED,
			      "commit result reason TARGET_REPLACED");
			check(io_uring_cq_ready(ring) == 0,
			      "rejected ticket produced no CQE");
			check(io_uring_sq_ready(ring) == 0,
			      "rejected ticket rolled SQ tail back (nothing enqueued)");
			io_uring_perm_ticket_free(tk);
		}

		/* The ring must still be usable after the rollback. */
		sqe = io_uring_get_sqe(ring);
		check(sqe != NULL, "ring SQE still available after rollback");
		io_uring_prep_nop(sqe);
		check(io_uring_submit(ring) == 1, "plain submit after rollback works");
		check(io_uring_wait_cqe(ring, &cqe) == 0,
		      "post-rollback NOP completes");
		check(cqe->res == 0, "post-rollback NOP result ok");
		io_uring_cqe_seen(ring, cqe);

		io_uring_perm_policy_free(tpol);
	}

	io_uring_perm_policy_free(pol);
	(void) tmpdir;
}

/* Boundary: duplicate submission of the same request. */
static void test_duplicate(const char *tmpdir, struct io_uring *ring)
{
	char path[256], fp1[256], fp2[256];
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_rule rule;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct io_uring_perm_stats stats;
	io_uring_perm_ticket *tk;
	struct io_uring_perm_request treq;
	struct io_uring_perm_result tres;
	char buf[64];
	struct read_arg ra;
	struct io_uring_cqe *cqe;
	int rc;

	check(make_temp_path(path, sizeof(path), "dup.txt") == 0,
	      "create duplicate test target");
	check(write_file(path, "dup-data") == 0, "write duplicate target");

	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	memset(&rule, 0, sizeof(rule));
	rule.path = path;
	rule.op_mask = (1ULL << IO_URING_PERM_OP_READ) |
		       (1ULL << IO_URING_PERM_OP_NOP);
	rule.decision = IO_URING_PERM_ALLOW;
	io_uring_perm_policy_add_rule(pol, &rule);

	/* Explicit request id: same id twice -> duplicate. */
	memset(&req, 0, sizeof(req));
	req.id = 1001;
	req.target.path = path;
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_READ;

	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_ALLOW, "first submission of request id 1001 allowed");
	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_DENY &&
	      res.reason == IO_URING_PERM_REASON_DUPLICATE,
	      "second submission of same request id rejected DUPLICATE");
	io_uring_perm_policy_stats(pol, &stats);
	check(stats.duplicates == 1, "duplicate counter incremented");

	io_uring_perm_policy_dedup_clear(pol);
	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_ALLOW, "after dedup clear the request is allowed again");

	/* Zero id: content fingerprint identifies the same request. */
	check(make_temp_path(fp1, sizeof(fp1), "fp1.txt") == 0, "create fp1");
	check(make_temp_path(fp2, sizeof(fp2), "fp2.txt") == 0, "create fp2");
	write_file(fp1, "a");
	write_file(fp2, "b");

	memset(&rule, 0, sizeof(rule));
	rule.op_mask = 1ULL << IO_URING_PERM_OP_READ;
	rule.decision = IO_URING_PERM_ALLOW;
	rule.path = fp1;
	check(io_uring_perm_policy_add_rule(pol, &rule) == 0,
	      "allow rule for fingerprint target fp1");
	rule.path = fp2;
	check(io_uring_perm_policy_add_rule(pol, &rule) == 0,
	      "allow rule for fingerprint target fp2");

	memset(&req, 0, sizeof(req));
	req.id = 0;
	req.user_data = 4242;
	req.target.path = fp1;
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_READ;
	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_ALLOW, "fingerprint request first seen allowed");
	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_DENY &&
	      res.reason == IO_URING_PERM_REASON_DUPLICATE,
	      "identical content fingerprint rejected as duplicate");
	req.target.path = fp2;
	check(io_uring_perm_check(pol, &req, &res) ==
	      IO_URING_PERM_ALLOW, "same shape but different target is distinct");

	/* Ticket-level duplicate: a second begin with the same id fails. */
	if (!ring_skip && ring) {
		memset(&treq, 0, sizeof(treq));
		treq.id = 3003;
		treq.target.path = path;
		treq.target.fd = -1;
		treq.target.flags = IO_URING_PERM_TARGET_PATH;
		treq.op = IO_URING_PERM_OP_NOP;
		treq.opcode = IORING_OP_NOP;

		tk = io_uring_perm_begin(ring, pol, &treq, &tres);
		check(tk != NULL, "ticket begin for id 3003 allowed");
		{
			io_uring_perm_ticket *tk2 =
				io_uring_perm_begin(ring, pol, &treq, &tres);
			check(tk2 == NULL &&
			      tres.reason == IO_URING_PERM_REASON_DUPLICATE,
			      "concurrent-style second ticket for same request denied");
		}
		io_uring_perm_cancel(ring, tk);
		io_uring_perm_ticket_free(tk);
		check(io_uring_sq_ready(ring) == 0,
		      "canceled ticket leaves SQ empty");

		/* End-to-end checked read through io_uring_perm_submit(),
		 * followed by the identical duplicate submission. */
		memset(buf, 0, sizeof(buf));
		ra.buf = buf;
		ra.len = sizeof(buf);

		memset(&req, 0, sizeof(req));
		req.id = 2002;
		req.target.path = path;
		req.target.fd = -1;
		req.target.flags = IO_URING_PERM_TARGET_PATH;
		req.op = IO_URING_PERM_OP_READ;
		req.flags = IO_URING_PERM_F_VERIFY_TARGET |
			    IO_URING_PERM_F_PIN_FD;

		rc = io_uring_perm_submit(ring, pol, &req, prep_read_cb,
					   &ra, &res);
		check(rc == 1, "checked read submission enqueues 1 SQE");
		check(res.decision == IO_URING_PERM_ALLOW,
		      "checked read result ALLOW");
		check(io_uring_wait_cqe(ring, &cqe) == 0,
		      "checked read CQE reaped");
		check(cqe->res == (int) strlen("dup-data"),
		      "checked read returns file length");
		check(memcmp(buf, "dup-data", strlen("dup-data")) == 0,
		      "checked read data matches target");
		io_uring_cqe_seen(ring, cqe);

		rc = io_uring_perm_submit(ring, pol, &req, prep_read_cb,
					   &ra, &res);
		check(rc < 0 && res.reason ==
		      IO_URING_PERM_REASON_DUPLICATE,
		      "duplicate checked submission rejected before enqueue");
		check(io_uring_cq_ready(ring) == 0,
		      "duplicate submission produced no CQE");
		check(io_uring_sq_ready(ring) == 0,
		      "duplicate submission left no pending SQE");
	}

	io_uring_perm_policy_free(pol);
	(void) tmpdir;
}

/* Denied submissions must never reach the ring. */
static void test_denied_never_enqueues(const char *tmpdir,
				       struct io_uring *ring)
{
	char path[256];
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	struct read_arg ra;
	char buf[32];
	int rc;

	if (ring_skip || !ring)
		return;

	check(make_temp_path(path, sizeof(path), "denied.txt") == 0,
	      "create denied target");
	write_file(path, "nope");

	/* Default-deny policy with no rules: every request is rejected. */
	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	memset(buf, 0, sizeof(buf));
	ra.buf = buf;
	ra.len = sizeof(buf);

	memset(&req, 0, sizeof(req));
	req.id = 4001;
	req.target.path = path;
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_READ;
	req.flags = IO_URING_PERM_F_VERIFY_TARGET |
		    IO_URING_PERM_F_PIN_FD;

	rc = io_uring_perm_submit(ring, pol, &req, prep_read_cb, &ra, &res);
	check(rc == -EPERM && res.reason == IO_URING_PERM_REASON_NO_RULE,
	      "unauthorized submit returns -EPERM with NO_RULE");
	check(io_uring_sq_ready(ring) == 0 &&
	      io_uring_cq_ready(ring) == 0,
	      "denied submit consumed no SQE and produced no CQE");

	/* Deleted target through the full submit path -> -ENOENT. */
	unlink(path);
	rc = io_uring_perm_submit(ring, pol, &req, prep_read_cb, &ra, &res);
	check(rc == -ENOENT && res.reason ==
	      IO_URING_PERM_REASON_TARGET_MISSING,
	      "submit to deleted target returns -ENOENT TARGET_MISSING");
	check(io_uring_sq_ready(ring) == 0 &&
	      io_uring_cq_ready(ring) == 0,
	      "deleted-target submit consumed no SQE");

	io_uring_perm_policy_free(pol);
	(void) tmpdir;
}

/* Performance gate: 100k validations <= 200 ms. */
static double perf_round(struct io_uring_perm_policy *pol,
			 const char *path, int verify, uint64_t *sink)
{
	enum { N = 100000 };
	struct io_uring_perm_request req;
	struct io_uring_perm_result res;
	double t0, t1;
	int i;

	memset(&req, 0, sizeof(req));
	req.target.path = path;
	req.target.fd = -1;
	req.target.flags = IO_URING_PERM_TARGET_PATH;
	req.op = IO_URING_PERM_OP_READ;
	if (verify)
		req.flags = IO_URING_PERM_F_VERIFY_TARGET;

	io_uring_perm_policy_dedup_clear(pol);
	t0 = now_ms();
	for (i = 0; i < N; i++) {
		enum io_uring_perm_decision d;

		req.id = (uint64_t) i + 1;
		d = io_uring_perm_check(pol, &req, &res);
		if (d != IO_URING_PERM_ALLOW) {
			printf("FAIL - perf iteration %d rejected: %s\n", i,
			       res.message);
			failures++;
			break;
		}
		*sink += res.dedup_key ^ (uint64_t) res.rule_index;
	}
	t1 = now_ms();
	return t1 - t0;
}

static void test_performance(const char *path)
{
	struct io_uring_perm_policy *pol;
	struct io_uring_perm_rule rule;
	double best_hot = 1e9, best_verify = 1e9;
	double elapsed;
	uint64_t sink = 0;
	int round;
	int warm;
	const char *limit_env = getenv("PERM_PERF_LIMIT_MS");
	double limit_ms = limit_env ? atof(limit_env) : 200.0;

	pol = io_uring_perm_policy_new(IO_URING_PERM_DENY);
	io_uring_perm_policy_dedup_init(pol, 131072);

	memset(&rule, 0, sizeof(rule));
	rule.decision = IO_URING_PERM_ALLOW;
	rule.op_mask = (1ULL << IO_URING_PERM_OP_READ) |
		       (1ULL << IO_URING_PERM_OP_WRITE);
	rule.path = path;
	io_uring_perm_policy_add_rule(pol, &rule);

	rule.path = "/nonexistent/perm-bench/prefix/";
	rule.flags = IO_URING_PERM_RULE_PREFIX;
	io_uring_perm_policy_add_rule(pol, &rule);
	rule.flags = 0;

	rule.path = path;
	rule.op_mask = 1ULL << IO_URING_PERM_OP_READ;
	io_uring_perm_policy_add_rule(pol, &rule);

	/* Warm up caches, the dedup table and branch predictors. */
	for (warm = 0; warm < 2000; warm++) {
		struct io_uring_perm_request wreq;
		struct io_uring_perm_result wres;

		memset(&wreq, 0, sizeof(wreq));
		wreq.target.path = path;
		wreq.target.fd = -1;
		wreq.target.flags = IO_URING_PERM_TARGET_PATH;
		wreq.op = IO_URING_PERM_OP_READ;
		wreq.id = (uint64_t) warm + 1000000ULL;
		io_uring_perm_check(pol, &wreq, &wres);
	}
	io_uring_perm_policy_dedup_clear(pol);

	for (round = 0; round < 7; round++) {
		elapsed = perf_round(pol, path, 0, &sink);
		if (elapsed < best_hot)
			best_hot = elapsed;
		printf("perm-bench hot      round %d: %8.3f ms "
		       "(%5.3f us/check)\n", round, elapsed,
		       elapsed * 1000.0 / 100000.0);
	}
	for (round = 0; round < 7; round++) {
		elapsed = perf_round(pol, path, 1, &sink);
		if (elapsed < best_verify)
			best_verify = elapsed;
		printf("perm-bench verify   round %d: %8.3f ms "
		       "(%5.3f us/check, incl. fstatat)\n", round, elapsed,
		       elapsed * 1000.0 / 100000.0);
	}

	printf("perm-bench sink=%llu best_hot=%.3f ms best_verify=%.3f ms "
	       "limit=%.1f ms\n", (unsigned long long) sink, best_hot,
	       best_verify, limit_ms);

	if (running_under_sanitizer()) {
		printf("ok - perf gate skipped under sanitizer build "
		       "(timings reported above)\n");
	} else {
		check(best_hot <= limit_ms,
		      "100k validation overhead <= 200 ms (hot policy path)");
		check(best_verify <= limit_ms,
		      "100k validation overhead <= 200 ms (with target stat)");
	}

	io_uring_perm_policy_free(pol);
}

int main(void)
{
	char dir[256];
	char allowed[512], denied[512], perf[512];
	struct io_uring ring;
	int ring_inited = 0;

	setvbuf(stdout, NULL, _IONBF, 0);

	if (make_tmp_dir(dir, sizeof(dir)) != 0) {
		printf("FAIL - cannot create temp directory: %s\n",
		       strerror(errno));
		return 1;
	}

	snprintf(allowed, sizeof(allowed), "%s/allowed.txt", dir);
	snprintf(denied, sizeof(denied), "%s/denied.txt", dir);
	snprintf(perf, sizeof(perf), "%s/perf.txt", dir);
	write_file(allowed, "authorized content");
	write_file(denied, "forbidden content");
	write_file(perf, "perf content");

	printf("== perm-check: temp dir %s ==\n", dir);

	test_naming_and_opmap();
	test_policy_flow(allowed, denied);
	test_unknown_op_report();
	test_deleted_target(dir);

	if (io_uring_queue_init(16, &ring, 0) != 0) {
		printf("SKIP - io_uring ring unavailable in this environment\n");
		ring_skip = 1;
	} else {
		ring_inited = 1;
	}

	test_replaced_target(dir, ring_inited ? &ring : NULL);
	test_duplicate(dir, ring_inited ? &ring : NULL);
	test_denied_never_enqueues(dir, ring_inited ? &ring : NULL);
	test_performance(perf);

	if (ring_inited)
		io_uring_queue_exit(&ring);

	if (failures) {
		printf("perm-check: %d FAILURE(S)\n", failures);
		return 1;
	}
	printf("perm-check: all checks passed\n");
	return ring_skip ? 77 : 0;
}
