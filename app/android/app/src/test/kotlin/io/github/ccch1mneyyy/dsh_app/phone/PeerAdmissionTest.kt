package io.github.ccch1mneyyy.dsh_app.phone

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerAdmissionTest {
    private val appUid = 10344

    @Test fun sameUidIsAlwaysAdmitted() {
        assertTrue(peerAdmitted(appUid, appUid, allowRoot = false))
        assertTrue(peerAdmitted(appUid, appUid, allowRoot = true))
    }

    @Test fun rootPeerOnlyWhenTheChrootLaunchAllowsIt() {
        assertFalse(peerAdmitted(0, appUid, allowRoot = false))
        assertTrue(peerAdmitted(0, appUid, allowRoot = true))
    }

    @Test fun otherUidsAreRefusedEvenWhenRootIsAllowed() {
        assertFalse(peerAdmitted(1000, appUid, allowRoot = true))
        assertFalse(peerAdmitted(10345, appUid, allowRoot = true))
        assertFalse(peerAdmitted(-1, appUid, allowRoot = true))
    }
}
