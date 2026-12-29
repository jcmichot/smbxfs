/* SPDX-License-Identifier: BSD-2-Clause
 * Real SQLite rollback-journal workload. Use a fresh disposable database.
 * The two paths must name the same file via independent SMB mounts.
 */
#include <sys/types.h>
#include <sys/wait.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef SMBXFS_BASE_SQLITE
/* FreeBSD's private shared library ships without the public header.
 * Only use public SQLite ABI functions in the isolated guest harness. */
typedef struct sqlite3 sqlite3;
extern int sqlite3_open(const char *, sqlite3 **);
extern int sqlite3_close(sqlite3 *);
extern const char *sqlite3_errmsg(sqlite3 *);
extern const char *sqlite3_libversion(void);
extern int sqlite3_exec(sqlite3 *, const char *,
    int (*)(void *, int, char **, char **), void *, char **);
#define SQLITE_BUSY 5
#else
#include <sqlite3.h>
#endif

static sqlite3 *
open_db(const char *path)
{
	sqlite3 *db = NULL;
	if (sqlite3_open(path, &db))
		errx(1, "open: %s", sqlite3_errmsg(db));
	return db;
}

static int
scalar(void *arg, int count, char **values, char **names)
{
	(void)names;
	if (count != 1 || !values[0])
		return 1;
	snprintf(arg, 64, "%s", values[0]);
	return 0;
}

static void
run(sqlite3 *db, const char *sql, const char *expected)
{
	char result[64] = "";
	int rc = sqlite3_exec(db, sql, expected ? scalar : NULL, result, NULL);
	if (rc)
		errx(1, "rc=%d %s: %s", rc, sql, sqlite3_errmsg(db));
	if (expected && strcmp(result, expected))
		errx(1, "%s: expected %s, got %s", sql, expected, result);
}

static void
finish(sqlite3 *db)
{
	if (sqlite3_close(db))
		errx(1, "close failed");
}

static double
now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

int
main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "--contender")) {
		sqlite3 *db = open_db(argv[2]);
		run(db, "SELECT sum(n) FROM sample", "8");
		int rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
		if (rc != SQLITE_BUSY)
			errx(1, "expected SQLITE_BUSY, got %d", rc);
		finish(db);
		return 0;
	}
	if (argc != 3)
		return 2;
	alarm(120);
	printf("SQLite %s\n", sqlite3_libversion());
	sqlite3 *db = open_db(argv[1]);
	run(db, "PRAGMA journal_mode=DELETE", "delete");
	run(db, "PRAGMA synchronous=FULL", NULL);
	run(db, "CREATE TABLE sample(n INTEGER)", NULL);
	double start = now();
	for (int i = 0; i < 8; i++)
		run(db, "BEGIN IMMEDIATE; INSERT INTO sample VALUES(1); COMMIT", NULL);
	printf("SQL8 seconds=%.6f\n", now() - start);
	run(db, "BEGIN IMMEDIATE; INSERT INTO sample VALUES(99)", NULL);
	pid_t child = fork();
	if (child < 0)
		err(1, "fork");
	if (!child) {
		execl(argv[0], argv[0], "--contender", argv[2], (char *)NULL);
		_exit(127);
	}
	int status;
	if (waitpid(child, &status, 0) != child || status != 0)
		errx(1, "contender failed");
	run(db, "ROLLBACK", NULL);
	finish(db);
	db = open_db(argv[2]);
	run(db, "INSERT INTO sample VALUES(2)", NULL);
	finish(db);
	db = open_db(argv[1]);
	run(db, "SELECT sum(n) FROM sample", "10");
	run(db, "PRAGMA integrity_check", "ok");
	finish(db);
	puts("PASS SQLite isolation, BUSY, rollback, reopen, integrity_check");
	return 0;
}
