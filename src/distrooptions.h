/* Options for the TP-Link Archer AX20 v1 (BCM6755, Linux 4.1.52).
 * Build with ax20/build.sh */

/* The stock dropbear holds port 22 */
#define DROPBEAR_DEFPORT "2222"
#define DROPBEAR_PIDFILE "/var/run/dropbear-ax20.pid"

/* /etc is a ramfs rebuilt from flash on every boot, /data persists */
#define RSA_PRIV_FILENAME "/data/dropbear/dropbear_rsa_host_key"
#define ECDSA_PRIV_FILENAME "/data/dropbear/dropbear_ecdsa_host_key"
#define ED25519_PRIV_FILENAME "/data/dropbear/dropbear_ed25519_host_key"
#define DROPBEAR_AUTHORIZED_KEYS_DIR "/data/dropbear"

/* grantpt() fails on this firmware */
#define DROPBEAR_LINUX_PTMX 1

/* /tmp/ax20/bin is where ax20boot.sh puts programs from the USB stick */
#define DEFAULT_ROOT_PATH "/usr/sbin:/usr/bin:/sbin:/bin:/tmp/ax20/bin"

/* No sftp-server on the device, use "scp -O" */
#define DROPBEAR_SFTPSERVER 0

/* 1.5GHz Cortex-A7, speed matters more than a few kB */
#define DROPBEAR_SMALL_CODE 0
