package io.github.ccch1mneyyy.dsh_app.phone

/**
 * Whether a local-socket peer may talk to an app-owned bridge.
 *
 * Same-uid is the default. Kernel chroot launches run the guest as real uid 0, so the
 * phone and SIWC bridges allow uid 0 only for the launch that actually uses chroot
 * (the per-launch token/secret still authenticates the connection).
 */
internal fun peerAdmitted(peerUid: Int, appUid: Int, allowRoot: Boolean): Boolean =
    peerUid == appUid || (allowRoot && peerUid == 0)
