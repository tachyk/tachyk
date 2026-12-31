/*
 * tachyk OS PID 1 launcher (/init)
 *
 * Minimal static C init for a shell-less, read-only UKI appliance.
 * Mounts virtual filesystems, applies /etc/sysctl-hardening.conf,
 * brings up loopback, mounts the persistent data partition if configured,
 * and supervises /usr/bin/tachyk serve.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define TACHYK_BIN "/usr/bin/tachyk"
#define SYSCTL_FILE "/etc/sysctl-hardening.conf"
#define DATA_DIR "/var/lib/tachyk"
#define MAX_CMDLINE 4096

static volatile sig_atomic_t g_shutdown = 0;
static volatile pid_t g_child_pid = -1;

struct boot_config {
    char hostname[128];
    char listen[128];
    char k8s_http[128];
    char data_dev[128];
    char data_fstype[32];
    char node_id[32];
    char raft_addr[128];
    char peers[512];
};

static void log_msg(const char *msg) {
    (void)write(STDERR_FILENO, "[tachyk-init] ", 14);
    (void)write(STDERR_FILENO, msg, strlen(msg));
    (void)write(STDERR_FILENO, "\n", 1);
}

static void on_shutdown_signal(int sig) {
    (void)sig;
    g_shutdown = 1;
    if (g_child_pid > 1) {
        kill(g_child_pid, SIGTERM);
    }
}

static void ensure_dir(const char *path, mode_t mode) {
    if (mkdir(path, mode) != 0 && errno != EEXIST) {
        /* Read-only rootfs mountpoints are pre-created at build time. */
    }
}

static void mount_fs(const char *src, const char *target, const char *fstype,
                     unsigned long flags, const char *data) {
    ensure_dir(target, 0755);
    if (mount(src, target, fstype, flags, data) != 0 && errno != EBUSY) {
        char buf[256];
        snprintf(buf, sizeof(buf), "mount %s (%s) failed: errno=%d", target, fstype, errno);
        log_msg(buf);
    }
}

static void setup_virtual_filesystems(void) {
    mount_fs("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_fs("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_fs("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    mount_fs("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=0620");
    mount_fs("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
    mount_fs("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777");
    mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_fs("bpf", "/sys/fs/bpf", "bpf", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
}

static void bring_up_loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        (void)ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    close(fd);
}

static char *trim_whitespace(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static void apply_sysctl_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        log_msg("sysctl config not found, continuing with kernel defaults");
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = trim_whitespace(line);
        if (*p == '\0' || *p == '#') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        char *key = trim_whitespace(p);
        char *val = trim_whitespace(eq + 1);
        if (*key == '\0' || *val == '\0') {
            continue;
        }

        char proc_path[512];
        size_t pos = (size_t)snprintf(proc_path, sizeof(proc_path), "/proc/sys/");
        for (size_t i = 0; key[i] != '\0' && pos + 1 < sizeof(proc_path); i++) {
            proc_path[pos++] = (key[i] == '.') ? '/' : key[i];
        }
        proc_path[pos] = '\0';

        int fd = open(proc_path, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            (void)write(fd, val, strlen(val));
            (void)write(fd, "\n", 1);
            close(fd);
        }
    }
    fclose(fp);
}

static void parse_cmdline(struct boot_config *cfg) {
    snprintf(cfg->hostname, sizeof(cfg->hostname), "tachyk-node");
    snprintf(cfg->listen, sizeof(cfg->listen), "0.0.0.0:7443");
    snprintf(cfg->k8s_http, sizeof(cfg->k8s_http), "0.0.0.0:6443");
    cfg->data_dev[0] = '\0';
    snprintf(cfg->data_fstype, sizeof(cfg->data_fstype), "ext4");
    cfg->node_id[0] = '\0';
    cfg->raft_addr[0] = '\0';
    cfg->peers[0] = '\0';

    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char buf[MAX_CMDLINE];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';

    char *saveptr = NULL;
    for (char *tok = strtok_r(buf, " \t\r\n", &saveptr);
         tok != NULL;
         tok = strtok_r(NULL, " \t\r\n", &saveptr)) {
        if (strncmp(tok, "tachyk.hostname=", 16) == 0) {
            snprintf(cfg->hostname, sizeof(cfg->hostname), "%s", tok + 16);
        } else if (strncmp(tok, "tachyk.listen=", 14) == 0) {
            snprintf(cfg->listen, sizeof(cfg->listen), "%s", tok + 14);
        } else if (strncmp(tok, "tachyk.k8s_http=", 16) == 0) {
            snprintf(cfg->k8s_http, sizeof(cfg->k8s_http), "%s", tok + 16);
        } else if (strncmp(tok, "tachyk.data=", 12) == 0) {
            snprintf(cfg->data_dev, sizeof(cfg->data_dev), "%s", tok + 12);
        } else if (strncmp(tok, "tachyk.data_fs=", 15) == 0) {
            snprintf(cfg->data_fstype, sizeof(cfg->data_fstype), "%s", tok + 15);
        } else if (strncmp(tok, "tachyk.node_id=", 15) == 0) {
            snprintf(cfg->node_id, sizeof(cfg->node_id), "%s", tok + 15);
        } else if (strncmp(tok, "tachyk.raft_addr=", 17) == 0) {
            snprintf(cfg->raft_addr, sizeof(cfg->raft_addr), "%s", tok + 17);
        } else if (strncmp(tok, "tachyk.peers=", 13) == 0) {
            snprintf(cfg->peers, sizeof(cfg->peers), "%s", tok + 13);
        }
    }
}

static void mount_data_volume(const struct boot_config *cfg) {
    if (cfg->data_dev[0] != '\0') {
        if (mount(cfg->data_dev, DATA_DIR, cfg->data_fstype, MS_NOSUID | MS_NODEV, NULL) == 0) {
            log_msg("mounted persistent data volume at " DATA_DIR);
            return;
        }
        log_msg("persistent data mount failed, falling back to ephemeral tmpfs");
    }
    mount_fs("tmpfs", DATA_DIR, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0700");
}

static pid_t spawn_tachyk(const struct boot_config *cfg) {
    pid_t pid = fork();
    if (pid != 0) {
        return pid;
    }

    const char *argv[32];
    int argc = 0;
    argv[argc++] = TACHYK_BIN;
    argv[argc++] = "--data-dir";
    argv[argc++] = DATA_DIR;
    argv[argc++] = "serve";
    argv[argc++] = "--listen";
    argv[argc++] = cfg->listen;
    argv[argc++] = "--k8s-http";
    argv[argc++] = cfg->k8s_http;
    argv[argc++] = "--scheduler";
    argv[argc++] = "--rbac";
    argv[argc++] = "--mlock";

    if (cfg->node_id[0] != '\0' && cfg->raft_addr[0] != '\0') {
        argv[argc++] = "--node-id";
        argv[argc++] = cfg->node_id;
        argv[argc++] = "--raft-addr";
        argv[argc++] = cfg->raft_addr;
        if (cfg->peers[0] != '\0') {
            argv[argc++] = "--peers";
            argv[argc++] = cfg->peers;
            argv[argc++] = "--tls-cert";
            argv[argc++] = DATA_DIR "/pki/server.crt";
            argv[argc++] = "--tls-key";
            argv[argc++] = DATA_DIR "/pki/server.key";
            argv[argc++] = "--tls-client-ca";
            argv[argc++] = DATA_DIR "/pki/ca.crt";
        }
    }
    argv[argc] = NULL;

    char *const envp[] = {
        "PATH=/usr/bin",
        "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
        "TACHYK_DATA_DIR=" DATA_DIR,
        NULL,
    };

    execve(TACHYK_BIN, (char *const *)argv, envp);
    log_msg("execve(/usr/bin/tachyk) failed");
    _exit(127);
}

int main(void) {
    setup_virtual_filesystems();
    apply_sysctl_file(SYSCTL_FILE);
    bring_up_loopback();

    struct boot_config cfg;
    parse_cmdline(&cfg);
    (void)sethostname(cfg.hostname, strlen(cfg.hostname));
    mount_data_volume(&cfg);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_shutdown_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    log_msg("starting tachyk control plane");

    while (!g_shutdown) {
        pid_t child = spawn_tachyk(&cfg);
        if (child < 0) {
            log_msg("fork failed, retrying in 1s");
            sleep(1);
            continue;
        }
        g_child_pid = child;

        for (;;) {
            int status = 0;
            pid_t done = waitpid(-1, &status, 0);
            if (done < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (done == child) {
                g_child_pid = -1;
                break;
            }
        }

        if (!g_shutdown) {
            log_msg("tachyk exited unexpectedly, restarting in 2s");
            sleep(2);
        }
    }

    log_msg("shutting down cleanly");
    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
