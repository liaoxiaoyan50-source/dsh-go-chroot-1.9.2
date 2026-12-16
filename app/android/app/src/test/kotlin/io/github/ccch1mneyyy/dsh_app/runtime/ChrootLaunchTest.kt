package io.github.ccch1mneyyy.dsh_app.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChrootLaunchTest {
    private val runtime = "/data/user/0/io.github.ccch1mneyyy.dsh_app/files/runtime"
    private val root = "$runtime/rootfs"
    private val native = "/data/app/x/lib/arm64"
    private val command = "echo \$\$ > /tmp/dsh-web.pid; exec /usr/local/bin/dsh web --host 127.0.0.1 --port 3080 --no-open"

    private val fixedBinds = listOf(
        "/dev", "/dev/urandom:/dev/random", "/proc", "/proc/self/fd:/dev/fd",
        "/proc/self/fd/0:/dev/stdin", "/proc/self/fd/1:/dev/stdout", "/proc/self/fd/2:/dev/stderr",
        "/sys", "$root/var/lib/dsh-app/empty:/sys/fs/selinux",
        "$root/var/lib/dsh-app/shm:/dev/shm", "/system", "/apex",
    )
    private val guest = listOf("/usr/bin/env", "-i", "HOME=/root", "EMPTY=", "TZ=Asia/Shanghai", "/bin/sh", "-c", command)

    private fun proot(binds: List<String> = fixedBinds, tail: List<String> = guest) = listOf(
        "$native/libproot.so", "--kill-on-exit", "--link2symlink", "--sysvipc", "-L", "-0", "--rootfs=$root", "--cwd=/root",
    ) + binds.flatMap { listOf("-b", it) } + tail

    private val hostEnv = linkedMapOf(
        "PATH" to "/system/bin:/system/xbin", "HOME" to "/files", "PROOT_TMP_DIR" to "/tmp",
        "PROOT_LOADER" to "$native/libproot-loader.so", "PROOT_L2S_DIR" to "$root/root/.l2s", "LD_LIBRARY_PATH" to native,
    )

    @Test fun theRuntimeTemplateMapsOntoChroot() {
        val plan = ChrootLaunch.prepare(root, proot(), hostEnv)
        assertEquals(listOf("su", "-c"), plan.argv.take(2))
        assertEquals(3, plan.argv.size)
        val script = plan.argv[2]
        // BusyBox probe, private mount namespace, fresh procfs, recursive /dev and /sys binds.
        assertTrue(script.contains("unshare -m --propagation private"))
        assertTrue(script.contains("chroot / true"))
        assertTrue(script.contains("-t proc proc"))
        assertTrue(script.contains("-o rbind /dev"))
        assertTrue(script.contains("-o rbind /sys"))
        // The guest argv (env -i, assignments, command) is passed through as one quoted tail.
        assertTrue(script.contains("/usr/bin/env"))
        assertTrue(script.contains("exec /usr/local/bin/dsh web"))
        // The fixed binds become kernel mounts under the rootfs; the same-path alias is dropped.
        assertTrue(script.contains("'$root/var/lib/dsh-app/empty'"))
        assertTrue(script.contains("\"\$ROOT/sys/fs/selinux\""))
        assertTrue(script.contains("'$root/var/lib/dsh-app/shm'"))
        assertTrue(script.contains("\"\$ROOT/dev/shm\""))
        assertTrue(script.contains("'/system'"))
        assertTrue(script.contains("\"\$ROOT/system\""))
        assertTrue(script.contains("'/apex'"))
        assertFalse(script.contains("libproot"))
        // The shell publishes its pid so stop() can kill the root tree.
        assertTrue(script.contains("'$root/tmp/dsh-chroot.pid'"))
        // su runs clean: only PATH is kept for su's own shell and the BusyBox probe.
        assertEquals(mapOf("PATH" to "/system/bin:/system/xbin:/data/adb/ksu/bin"), plan.environment)
    }

    @Test fun phoneStorageAndTheRootfsAliasPassThrough() {
        val binds = fixedBinds + listOf("/storage/emulated/0:/sdcard", "/storage", "$root:$root")
        val script = ChrootLaunch.prepare(root, proot(binds), hostEnv).argv[2]
        assertTrue(script.contains("'/storage/emulated/0'"))
        assertTrue(script.contains("\"\$ROOT/sdcard\""))
        assertTrue(script.contains("'/storage'"))
        assertTrue(script.contains("\"\$ROOT/storage\""))
        // The same-path rootfs alias is not mounted inside chroot.
        assertFalse(script.contains("-o bind '$root'"))
    }

    @Test fun unsupportedBindsStayOnProot() {
        val binds = fixedBinds + listOf("/some/odd/path:/srv/odd")
        try {
            ChrootLaunch.prepare(root, proot(binds), hostEnv)
            throw AssertionError("expected Unsupported")
        } catch (_: ChrootLaunch.Unsupported) {
        }
    }

    @Test fun stopScriptKillsTheRecordedShellTree() {
        val script = ChrootLaunch.stopScript(root, 10344)
        assertTrue(script.contains("'$root/tmp/dsh-chroot.pid'"))
        assertTrue(script.contains("kill_tree"))
        assertTrue(script.contains("kill -KILL"))
        assertTrue(script.contains("read -r SHELL_PID DSH_PID"))
        // Every root-owned file anywhere in the rootfs is handed back to the app uid for a later PRoot launch.
        assertTrue(script.contains("find \"\$ROOT\" -user 0 -exec chown -h 10344:10344 {} +"))
        assertFalse(script.contains("chown -R"))
    }

    @Test fun chownScriptHandsEveryRootOwnedEntryBack() {
        val script = ChrootLaunch.chownScript(root, 10344)
        assertTrue(script.contains("ROOT='$root'"))
        assertTrue(script.contains("find \"\$ROOT\" -user 0 -exec chown -h 10344:10344 {} +"))
        assertTrue(script.contains("[ -d \"\$ROOT\" ] || exit 0"))
    }

    @Test fun hasRootFilesUsesFindOutput() {
        val fake = kotlin.io.path.createTempFile("find", ".sh").toFile()
        fake.writeText("#!/bin/sh\necho \"\$1/root-owned\"\n")
        fake.setExecutable(true)
        try {
            assertTrue(ChrootLaunch.hasRootFiles("/tmp/rootfs", fake.absolutePath))
        } finally {
            fake.delete()
        }
        assertFalse(ChrootLaunch.hasRootFiles("/tmp/rootfs", "/no/such/find"))
    }

    @Test fun unavailableWhenNoSuBinaryIsExecutable() {
        assertEquals(ChrootLaunch.NOT_ROOTED, ChrootLaunch.unavailable("/no/such/su"))
        // A non-executable file is not a usable su either.
        val plain = kotlin.io.path.createTempFile("not-su", ".txt").toFile()
        try {
            assertEquals(ChrootLaunch.NOT_ROOTED, ChrootLaunch.unavailable(plain.absolutePath))
            // An executable file at the given path is accepted (the grant happens at launch).
            plain.setExecutable(true)
            assertEquals(null, ChrootLaunch.unavailable(plain.absolutePath))
        } finally {
            plain.delete()
        }
    }
}
