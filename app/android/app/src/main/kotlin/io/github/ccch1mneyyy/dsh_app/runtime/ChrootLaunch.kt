package io.github.ccch1mneyyy.dsh_app.runtime

import java.io.File

/**
 * Optional root-only launcher: the same prepared runtime command, run by a real kernel
 * `chroot(2)` inside a private mount namespace, under `su`.
 *
 * Unlike PRoot / tawcroot / Direct the guest is uid 0 (real root) and its `/proc`, `/dev`
 * and bind mounts are kernel mounts. It is opt-in: devices without a granted `su` fall back
 * to PRoot, and the app's other launch modes stay rootless.
 *
 * The command is assembled from the same manifest argv the other modes use, so the guest
 * environment, overlays and port are identical; only the launcher prefix and the mount
 * step differ. The mount sequence mirrors the verified chroot launcher of the companion
 * DeepSeek Shell project: BusyBox first (its `unshare --propagation private` and `chroot`
 * are the reliable ones), a fresh procfs, recursive `/dev` and `/sys` binds, and the
 * guest's own argv passed through unchanged.
 */
object ChrootLaunch {
    const val FAILED = "chrootFailed"
    const val NOT_ROOTED = "chrootNotRooted"
    const val UNSUPPORTED = "chrootUnsupported"

    /** BusyBox locations tried under `su`, most specific first. */
    private val BUSYBOX_CANDIDATES = listOf(
        "/data/adb/magisk/busybox",
        "/data/adb/ksu/bin/busybox",
        "/data/adb/ap/bin/busybox",
        "/system/xbin/busybox",
        "/system/bin/busybox",
    )

    /** `su` candidates; the first executable one is the probe. */
    private val SU_CANDIDATES = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su")

    class Unsupported(reason: String) : IllegalArgumentException("chroot: unsupported launch ($reason)")

    data class Plan(val argv: List<String>, val environment: Map<String, String>)

    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    private fun isGuestPath(value: String): Boolean =
        value.startsWith('/') && value != "/" && value.none { it == ':' || it == '\n' || it == '\u0000' }

    /** Pid file the running chroot shell writes (`<shellPid> <dshPid>`), inside the rootfs. */
    fun pidFile(rootfs: String): File = File(rootfs.trimEnd('/'), "tmp/dsh-chroot.pid")

    /**
     * Maps the expanded manifest argv (proot prefix + binds + `/usr/bin/env -i ...`) onto a
     * `su -c <script>` command. Only the fixed binds the runtime template uses and phone
     * storage are understood; anything else is [Unsupported] and the caller stays on PRoot.
     */
    fun prepare(rootfs: String, prootArgv: List<String>, hostEnvironment: Map<String, String>): Plan {
        val canonical = rootfs.trimEnd('/')
        require(isGuestPath(canonical)) { "chroot: invalid rootfs path" }
        val prefix = listOf(
            "--kill-on-exit", "--link2symlink", "--sysvipc", "-L", "-0", "--rootfs=$canonical", "--cwd=/root",
        )
        if (prootArgv.firstOrNull() == null || prootArgv.drop(1).take(prefix.size) != prefix) {
            throw Unsupported("prefix")
        }
        val envAt = prootArgv.indexOf("/usr/bin/env")
        if (envAt <= 1 + prefix.size || prootArgv.getOrNull(envAt + 1) != "-i") throw Unsupported("argv")
        val tail = prootArgv.drop(envAt)

        // Extra binds between the proot prefix and /usr/bin/env: phone storage (/sdcard,
        // /storage), the rootfs same-path alias, and the manifest's fixed binds. The fixed
        // /dev, /proc and /sys binds are recreated as kernel mounts below; the rest become
        // binds under the guest root. Unknown binds are refused so a changed template stays
        // on PRoot instead of being silently mis-mounted.
        val fixedGuests = setOf(
            "/dev", "/dev/random", "/proc", "/sys", "/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr",
            "/sys/fs/selinux", "/dev/shm", "/system", "/apex",
        )
        val binds = mutableListOf<Pair<String, String>>()
        var at = 1 + prefix.size
        while (at < envAt) {
            val arg = prootArgv[at]
            val value = when (arg) {
                "-b", "--bind" -> prootArgv.getOrNull(at + 1) ?: throw Unsupported("bind")
                else -> if (arg.startsWith("--bind=")) arg.substringAfter('=') else throw Unsupported("bind")
            }
            val parts = value.split(':')
            if (parts.size !in 1..2 || parts.any { !isGuestPath(it.trimEnd('/')) }) throw Unsupported("bind")
            val host = parts[0].trimEnd('/')
            val guest = parts.getOrElse(1) { host }.trimEnd('/')
            if (host == canonical && guest == canonical) {
                // PRoot's same-path rootfs alias has no meaning inside chroot.
            } else if (guest in fixedGuests || guest == "/sdcard" || guest == "/storage") {
                binds += host to guest
            } else {
                throw Unsupported("bind")
            }
            at += if (arg == "-b" || arg == "--bind") 2 else 1
        }

        val pidPath = pidFile(canonical).absolutePath

        // Inner script: runs inside the private mount namespace. Mounts are kernel mounts;
        // the guest argv is the manifest's own `/usr/bin/env -i ... /bin/sh -c ...`.
        val inner = buildString {
            append("set -eu; ")
            append("ROOT=").append(shellQuote(canonical)).append("; ")
            append("BB=\"\${DSH_BB:-}\"; ")
            append("if [ -n \"\$BB\" ]; then MNT=\"\$BB mount\"; CHROOT=\"\$BB chroot\"; else MNT=mount; CHROOT=chroot; fi; ")
            append("if [ ! -e \"\$ROOT/opt/node/bin/node\" ] || [ ! -e \"\$ROOT/usr/local/bin/dsh\" ]; then ")
            append("echo 'chroot: rootfs is not ready (missing opt/node/bin/node or usr/local/bin/dsh)' >&2; exit 127; fi; ")
            append("DSH_PID=; ")
            append("cleanup() { if [ -n \"\$DSH_PID\" ]; then kill -TERM \"\$DSH_PID\" 2>/dev/null || true; wait \"\$DSH_PID\" 2>/dev/null || true; fi; }; ")
            append("trap cleanup EXIT; trap 'exit 143' HUP INT TERM; ")
            append("mkdir -p \"\$ROOT/dev\" \"\$ROOT/proc\" \"\$ROOT/sys\" \"\$ROOT/root/.dsh\" \"\$ROOT/tmp\"; ")
            // A fresh procfs, then recursive binds so /dev/pts and friends come along.
            append("\$MNT -t proc proc \"\$ROOT/proc\" || exit 125; ")
            append("\$MNT -o rbind /dev \"\$ROOT/dev\" || exit 125; ")
            append("\$MNT -o rbind /sys \"\$ROOT/sys\" 2>/dev/null || true; ")
            // Fixed runtime binds: the empty dir masks Android's selinuxfs; the rootfs shm
            // dir is the guest's /dev/shm; /system and /apex are the font/data trees.
            binds.forEach { (host, guest) ->
                val target = when {
                    guest == "/dev" || guest == "/proc" || guest == "/sys" -> null
                    guest == "/dev/random" || guest == "/dev/fd" || guest == "/dev/stdin" ||
                        guest == "/dev/stdout" || guest == "/dev/stderr" -> null
                    else -> guest
                } ?: return@forEach
                if (!isGuestPath(guest)) throw Unsupported("bind")
                append("mkdir -p \"\$ROOT").append(target).append("\"; ")
                append("\$MNT -o bind ").append(shellQuote(host)).append(" \"\$ROOT").append(target)
                append("\" || exit 125; ")
            }
            // Run DSH in the background so the shell knows its pid; `wait` keeps this shell
            // (and its private mount namespace) alive for DSH's lifetime.
            append("\$CHROOT \"\$ROOT\" ")
            append(tail.joinToString(" ") { shellQuote(it) })
            append(" & DSH_PID=\$!; ")
            append("printf '%s %s\\n' \$\$ \"\$DSH_PID\" > ").append(shellQuote(pidPath)).append("; ")
            append("wait \$DSH_PID")
        }

        // Outer script (runs under su): find a capable BusyBox, then start the private mount
        // namespace with --propagation private so the mounts never propagate to the parent.
        // Devices without a capable BusyBox use the system unshare; without any unshare the
        // inner script still runs, in the su process's own mount namespace.
        val quotedInner = shellQuote(inner)
        val script = buildString {
            append("set -eu; ")
            append("BB=; for c in ").append(BUSYBOX_CANDIDATES.joinToString(" ") { shellQuote(it) }).append("; do ")
            append("if [ -x \"\$c\" ] && \"\$c\" unshare -m --propagation private \"\$c\" true 2>/dev/null ")
            append("&& \"\$c\" chroot / true 2>/dev/null; then BB=\"\$c\"; break; fi; done; ")
            append("if [ -z \"\$BB\" ] && command -v busybox >/dev/null 2>&1 && ")
            append("busybox unshare -m --propagation private busybox true 2>/dev/null && ")
            append("busybox chroot / true 2>/dev/null; then BB=\$(command -v busybox); fi; ")
            append("if [ -n \"\$BB\" ]; then export DSH_BB=\"\$BB\"; ")
            append("exec \"\$BB\" unshare -m --propagation private \"\$BB\" sh -c ").append(quotedInner).append("; ")
            append("elif command -v unshare >/dev/null 2>&1; then exec unshare -m /system/bin/sh -c ").append(quotedInner).append("; ")
            append("else exec /system/bin/sh -c ").append(quotedInner).append("; fi")
        }
        // su starts a clean environment; the guest argv carries env -i and its assignments.
        // Only PATH is kept for su's own shell and the BusyBox probe.
        val environment = mapOf("PATH" to "/system/bin:/system/xbin:/data/adb/ksu/bin")
        return Plan(listOf("su", "-c", script), environment)
    }

    /**
     * Script for `su -c` that stops a running chroot container: reads the pid file the
     * shell wrote and kills the shell's whole process tree (the kernel then drops the
     * private mount namespace, unmounting everything). Also used by [DshProcess.stop].
     *
     * chroot runs as uid 0, so files it wrote in the guest (DSH home, tmp, pnpm store,
     * Python caches, ...) become root-owned; every root-owned entry under the rootfs is
     * handed back to [uid] so a later PRoot launch (app uid) can still read and write them.
     */
    fun stopScript(rootfs: String, uid: Int): String {
        val canonical = rootfs.trimEnd('/')
        val pidPath = pidFile(canonical).absolutePath
        return buildString {
            append("set -eu; ")
            append("ROOT=").append(shellQuote(canonical)).append("; ")
            append("PIDFILE=").append(shellQuote(pidPath)).append("; ")
            append("if [ -f \"\$PIDFILE\" ]; then ")
            append("read -r SHELL_PID DSH_PID < \"\$PIDFILE\" 2>/dev/null || true; ")
            append("rm -f \"\$PIDFILE\"; ")
            // The pid file can outlive a DSH that exited on its own and the pid may have been
            // reused; only signal the recorded shell / DSH when their cmdline still matches.
            append("if [ -n \"\${SHELL_PID:-}\" ] && [ -r \"/proc/\$SHELL_PID/cmdline\" ] && ")
            append("grep -qaF 'ROOT=' \"/proc/\$SHELL_PID/cmdline\" 2>/dev/null; then ")
            append("kill_tree() { for c in \$(ps -o PID= -P \"\$1\" 2>/dev/null); do kill_tree \"\$c\"; done; kill -KILL \"\$1\" 2>/dev/null || true; }; ")
            append("if [ -n \"\${DSH_PID:-}\" ] && grep -qaF 'dsh --profile' \"/proc/\$DSH_PID/cmdline\" 2>/dev/null; then kill -KILL \"\$DSH_PID\" 2>/dev/null || true; fi; ")
            append("kill_tree \"\$SHELL_PID\"; fi; fi; ")
            append("find \"\$ROOT\" -user 0 -exec chown -h ").append(uid).append(":").append(uid).append(" {} + 2>/dev/null || true; ")
            append("true")
        }
    }

    /**
     * Hands every root-owned file in the rootfs back to [uid], including ones a crashed or
     * failed chroot start left behind. Used before a non-chroot launch when root files remain.
     */
    fun chownScript(rootfs: String, uid: Int): String {
        val canonical = rootfs.trimEnd('/')
        return buildString {
            append("set -eu; ")
            append("ROOT=").append(shellQuote(canonical)).append("; ")
            append("[ -d \"\$ROOT\" ] || exit 0; ")
            append("find \"\$ROOT\" -user 0 -exec chown -h ").append(uid).append(":").append(uid).append(" {} + 2>/dev/null || true; ")
            append("true")
        }
    }

    /**
     * Kernel chroot runs the guest as uid 0, so files it wrote are root-owned. This cheap
     * pre-launch probe reports whether any such entry remains (the app uid can stat ownership).
     */
    fun hasRootFiles(rootfs: String, findBinary: String = "/system/bin/find"): Boolean {
        if (!File(findBinary).canExecute()) return false
        return runCatching {
            val p = ProcessBuilder(findBinary, rootfs.trimEnd('/'), "-user", "0", "-print", "-quit")
                .redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().use { it.readText() }
            p.waitFor()
            out.isNotBlank()
        }.getOrDefault(false)
    }

    /**
     * Cheap availability probe: an executable `su` must exist. The grant itself happens at
     * launch. [suBinary] overrides the candidate list for tests.
     */
    fun unavailable(suBinary: String? = null): String? {
        if (suBinary != null) return if (File(suBinary).canExecute()) null else NOT_ROOTED
        return if (SU_CANDIDATES.any { File(it).canExecute() }) null else NOT_ROOTED
    }
}
