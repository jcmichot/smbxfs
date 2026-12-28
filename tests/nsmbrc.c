/* SPDX-License-Identifier: BSD-2-Clause
 * Test the real file reader with disposable fixtures and no network access.
 */
#include <sys/types.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../tools/nsmbrc.inc"

int
main(void)
{
	char dir[] = "/tmp/smbxfs-rc.XXXXXX";
	char out[32];
	(void)rc_password; /* Exercise the file parser without accessing the real home. */
	assert(mkdtemp(dir) && !chdir(dir));
	assert(!rc_read("missing", "nas", "lab", out, sizeof(out)));
	FILE *f = fopen("rc", "w");
	assert(f && !fchmod(fileno(f), 0600));
	fputs("[nas:other]\npassword=x\n[192.0.2.1:lab]\npassword=y\n"
	    "[NAS:lab]\r\n# private\r\npassword=a=#; b \r\n"
	    "[192.168.1.254:FREEBOX]\npassword=MiXeD=Value #1\n"
	    "[nas:WORKGROUP\\Alice]\npassword=DomainOnly\n"
	    "[::1:lab]\npassword=z", f);
	assert(!fclose(f));
	assert(rc_read("rc", "nas", "lab", out, sizeof(out)) == 1);
	assert(!strcmp(out, "a=#; b "));
	assert(rc_read("rc", "192.0.2.1", "lab", out, sizeof(out)) == 1);
	assert(!strcmp(out, "y"));
	assert(rc_read("rc", "::1", "lab", out, sizeof(out)) == 1);
	assert(!strcmp(out, "z"));
	/* Lookup folds case without altering the password or dropping a domain. */
	assert(rc_read("rc", "nas", "LAB", out, sizeof(out)) == 1);
	assert(!strcmp(out, "a=#; b "));
	assert(rc_read("rc", "192.168.1.254", "freebox", out, sizeof(out)) == 1);
	assert(!strcmp(out, "MiXeD=Value #1"));
	assert(rc_read("rc", "192.168.1.254", "FreeBox", out, sizeof(out)) == 1);
	assert(!strcmp(out, "MiXeD=Value #1"));
	assert(rc_read("rc", "NaS", "workgroup\\ALICE", out, sizeof(out)) == 1);
	assert(!strcmp(out, "DomainOnly"));
	assert(!rc_read("rc", "nas", "alice", out, sizeof(out)));
	assert(!rc_read("rc", "nas", "OTHER\\alice", out, sizeof(out)));
	assert(!rc_read("rc", "192.168.1.254", "freebox2", out, sizeof(out)));
	assert(rc_read("rc", "nas", "lab", out, 4) < 0 && errno == EOVERFLOW);
	assert(!symlink("rc", "link"));
	assert(rc_read("link", "nas", "lab", out, sizeof(out)) < 0);
	assert(!chmod("rc", 0644));
	assert(rc_read("rc", "nas", "lab", out, sizeof(out)) < 0 && errno == EPERM);
	assert(!chmod("rc", 0600));
	f = fopen("rc", "a");
	assert(f);
	/* Two matching passwords are ambiguous even with different casing. */
	fputs("\n[nas:LaB]\npassword=duplicate\n", f);
	assert(!fclose(f));
	assert(rc_read("rc", "nas", "lab", out, sizeof(out)) < 0 && !out[0]);
	assert(!unlink("link") && !unlink("rc") && !chdir("/") && !rmdir(dir));
	puts("PASS nsmbrc: case-insensitive lookup, literal passwords, domains, duplicates");
	return 0;
}
