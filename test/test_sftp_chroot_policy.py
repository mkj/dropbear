#!/usr/bin/env python3
"""Run without root: python3 test/test_sftp_chroot_policy.py.

Compile the actual chroot and privilege-switch functions with instrumented
credential/chroot calls. Directory walking, symlink rejection and directory
replacement use real filesystem calls. This does not replace a Linux root
integration test of the complete SSH server.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "src/svr-auth.c"
HARNESS = r'''
#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#define DROPBEAR_SFTP_CHROOT 1
#define DROPBEAR_SFTP_CHROOT_GROUP "sftponly"
#define SFTP_INTERNAL_NAME "internal-sftp"
#define DROPBEAR_SUCCESS 0
#define DROPBEAR_FAILURE -1
#define TRACE(x)
struct { struct {
    uid_t pw_uid; gid_t pw_gid; char *pw_name, *pw_dir;
    unsigned int sftp_chroot, authdone;
} authstate; } ses;
struct { gid_t utmp_gid; int have_utmp_gid; } svr_ses;
#define svr_sftp_chroot_user() (ses.authstate.sftp_chroot)
static uid_t uid;
static gid_t gid;
static int jailed, groups_set;
static const char *scenario, *fixture;
static struct stat home_st, parent_st;
static int is_case(const char *s) { return strcmp(scenario, s) == 0; }
static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static void unprivileged_in_jail(void) { assert(!jailed || uid != 0); }
static struct group *test_getgrnam(const char *name) {
    static char *members[] = { "alice", NULL };
    static struct group gr;
    assert(!jailed); /* No NSS lookups after the jail is entered. */
    assert(strcmp(name, "sftponly") == 0);
    gr.gr_gid = 77; gr.gr_mem = members;
    return &gr;
}
static int test_fstat(int fd, struct stat *st) {
    if (fstat(fd, st) < 0) return -1;
    /* Give the fixture trusted ancestors without needing host root. */
    st->st_uid = 0;
    st->st_mode = (st->st_mode & S_IFMT) | 0755;
    if (same_inode(st, &home_st)) {
        st->st_uid = is_case("root-home") ? 0 : 1001;
        if (is_case("other-owner")) st->st_uid = 1002;
        if (is_case("writable-home")) st->st_mode |= S_IWGRP;
    }
    if (same_inode(st, &parent_st)) {
        if (is_case("untrusted-parent")) st->st_uid = 1001;
        if (is_case("writable-parent")) st->st_mode |= S_IWOTH;
    }
    return 0;
}
static int test_initgroups(const char *name, gid_t g) {
    char old[PATH_MAX], moved[PATH_MAX];
    assert(!jailed && uid == 0 && g == 77 && strcmp(name, "alice") == 0);
    if (is_case("fail-initgroups")) return -1;
    groups_set = 1;
    if (is_case("replace-home")) {
        snprintf(old, sizeof(old), "%s/home", fixture);
        snprintf(moved, sizeof(moved), "%s/moved", fixture);
        assert(rename(old, moved) == 0);
        assert(symlink("/", old) == 0);
    }
    return 0;
}
static int test_setgid(gid_t g) {
    assert(!jailed && uid == 0 && groups_set);
    if (is_case("fail-setgid")) return -1;
    if (!is_case("wrong-gid")) gid = g;
    return 0;
}
static int test_fchdir(int fd) {
    assert(!jailed);
    if (is_case("fail-fchdir")) return -1;
    return fchdir(fd);
}
static int test_chroot(const char *path) {
    struct stat st;
    assert(!jailed && uid == 0 && groups_set);
    assert(strcmp(path, ".") == 0);
    assert(stat(".", &st) == 0 && same_inode(&st, &home_st));
    if (is_case("fail-chroot")) return -1;
    jailed = 1;
    return 0;
}
static int test_setuid(uid_t u) {
    assert(jailed && uid == 0 && u == 1001);
    if (is_case("fail-setuid")) return -1;
    if (!is_case("wrong-uid")) uid = u;
    return 0;
}
static int test_chdir(const char *path) {
    assert(jailed && uid == 1001 && strcmp(path, "/") == 0);
    return 0; /* The real cwd is already the selected jail directory. */
}
static int test_setresgid(gid_t r, gid_t e, gid_t s) {
    (void)r; (void)e; (void)s;
    abort(); /* No retained utmp group for SFTP-only connections. */
}
static void test_exit(int code) __attribute__((noreturn));
static void test_exit(int code) { assert(jailed && code == EXIT_FAILURE); exit(88); }
static void dropbear_exit(const char *fmt, ...) __attribute__((noreturn));
static void dropbear_exit(const char *fmt, ...) {
    va_list ap;
    unprivileged_in_jail();
    va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    exit(79);
}
static void dropbear_log(int priority, const char *fmt, ...) {
    (void)priority; (void)fmt; unprivileged_in_jail();
}
static char *test_strdup(const char *s) { unprivileged_in_jail(); return strdup(s); }
#define getgrnam test_getgrnam
#define fstat test_fstat
#define getuid() uid
#define geteuid() uid
#define getgid() gid
#define getegid() gid
#define initgroups test_initgroups
#define setgid test_setgid
#define setuid test_setuid
#define setresgid test_setresgid
#define chroot test_chroot
#define fchdir test_fchdir
#define chdir test_chdir
#define _exit test_exit
#define m_close(fd) assert(close(fd) == 0)
#define m_free free
#define m_strdup test_strdup
'''
MAIN = r'''
int main(int argc, char **argv) {
    char home[PATH_MAX];
    assert(argc == 4);
    fixture = argv[1]; scenario = argv[2];
    snprintf(home, sizeof(home), "%s/home", fixture);
    assert(stat(home, &home_st) == 0 && stat(fixture, &parent_st) == 0);
    ses.authstate.pw_uid = is_case("root-account") ? 0 : 1001;
    ses.authstate.pw_gid = 77;
    ses.authstate.pw_name = "alice";
    ses.authstate.pw_dir = strdup(argv[3]);
    ses.authstate.authdone = 1;
    svr_sftp_chroot();
    assert(jailed && ses.authstate.sftp_chroot && uid == 1001 && gid == 77);
    assert(strcmp(ses.authstate.pw_dir, "/") == 0);
    svr_switch_user();
    assert(!svr_ses.have_utmp_gid);
    free(ses.authstate.pw_dir);
    return 0;
}
'''


class ChrootPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="dropbear-chroot-test-")
        cls.addClassCleanup(cls.build.cleanup)
        src = SOURCE.read_text()
        start = src.index("#if DROPBEAR_SFTP_CHROOT\n/*")
        end = src.index("/* Send a success message", start)
        switch_start = src.index("#if DROPBEAR_SVR_DROP_PRIVS\n/* Returns")
        switch_end = src.index("void svr_raise_gid_utmp", switch_start)
        cfile = Path(cls.build.name) / "harness.c"
        cfile.write_text(HARNESS + src[start:end] + src[switch_start:switch_end] + MAIN)
        cls.binaries = {}
        for internal, command in ((1, "internal-sftp"), (0, "internal-sftp"),
                                  (1, "/.sftpserver"), (0, "/.sftpserver")):
            for early_drop in (0, 1):
                key = (internal, command, early_drop)
                binary = Path(cls.build.name) / ("harness-%d" % len(cls.binaries))
                subprocess.run([os.environ.get("CC", "cc"), "-std=c99", "-Wall",
                                "-Wextra", "-Wno-unused-function", "-Werror",
                                "-fsanitize=address,undefined", "-g",
                                "-DDROPBEAR_SFTP_INTERNAL=%d" % internal,
                                "-DDROPBEAR_SVR_DROP_PRIVS=%d" % early_drop,
                                '-DDROPBEAR_SFTP_CHROOT_SERVER="%s"' % command,
                                str(cfile), "-o", str(binary)], check=True)
                cls.binaries[key] = binary

    def run_case(self, key, scenario, expected):
        with tempfile.TemporaryDirectory(prefix="dropbear-chroot-fs-") as tmp:
            base = Path(tmp).resolve()
            home = base / "home"
            home.mkdir()
            path = str(home)
            if scenario == "home-symlink":
                (base / "link").symlink_to(home, target_is_directory=True)
                path = str(base / "link")
            elif scenario == "parent-symlink":
                (base / "link").symlink_to(base, target_is_directory=True)
                path = str(base / "link/home")
            elif scenario == "relative":
                path = "home"
            elif scenario == "dot":
                path = str(base) + "/./home"
            elif scenario == "dotdot":
                path = str(base) + "/home/../home"
            elif scenario == "trailing-slash":
                path += "/"
            elif scenario == "not-directory":
                (base / "file").touch()
                path = str(base / "file")
            result = subprocess.run([str(self.binaries[key]), str(base), scenario, path],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertNotIn("AddressSanitizer", result.stderr)
            self.assertNotIn("runtime error:", result.stderr)

    def test_policy_matrix(self):
        for key in self.binaries:
            for scenario in ("user-home", "root-home"):
                with self.subTest(key=key, scenario=scenario):
                    permitted = scenario == "root-home" or key[:2] == (1, "internal-sftp")
                    self.run_case(key, scenario, 0 if permitted else 79)

    def test_traversal_and_failures(self):
        for early_drop in (0, 1):
            key = (1, "internal-sftp", early_drop)
            for scenario in ("other-owner", "writable-home", "untrusted-parent",
                             "writable-parent", "home-symlink", "parent-symlink",
                             "relative", "dot", "dotdot", "not-directory",
                             "root-account", "fail-initgroups", "fail-setgid",
                             "fail-fchdir", "fail-chroot"):
                with self.subTest(early_drop=early_drop, scenario=scenario):
                    self.run_case(key, scenario, 79)
            for scenario in ("fail-setuid", "wrong-uid", "wrong-gid"):
                with self.subTest(early_drop=early_drop, scenario=scenario):
                    self.run_case(key, scenario, 88)
            for scenario in ("replace-home", "trailing-slash"):
                with self.subTest(early_drop=early_drop, scenario=scenario):
                    self.run_case(key, scenario, 0)


if __name__ == "__main__":
    unittest.main()
