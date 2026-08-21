"""
SwarmAuth - Attack Simulations
=================================

Consolidates the four simulated attacks used to validate SwarmAuth's
security guarantees, all implemented as polymorphic subclasses of a
common ``BaseAttackTest`` abstract base class:

    - UnauthorizedDroneTest     : rogue, never-registered drone.
    - ReplayAttackTest          : captured-packet replay.
    - ImpersonationAttackTest   : stolen certificate, different key.
    - MITMAttackTest            : ephemeral-key substitution during
                                   the ECDH key-exchange phase.

Inheritance & Polymorphism
----------------------------
Every attack test overrides ``run_test(leader, member=None)``. Tests
that only need one drone (``UnauthorizedDroneTest``) simply ignore
the optional ``member`` argument, which means a caller can iterate
over a heterogeneous list of attack objects and invoke them
uniformly:

    for attack in [unauthorized_test, replay_test,
                   impersonation_test, mitm_test]:
        result = attack.run_test(leader, member)

This mirrors exactly how ``main.py`` and ``traffic_test.py`` already
call each test, so no call sites need to change.
"""

from abc import ABC, abstractmethod

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from models import Drone


# ==================================================================
# BaseAttackTest
# ==================================================================

class BaseAttackTest(ABC):
    """
    Common contract shared by every simulated attack.

    Subclasses receive whatever collaborators they need (the
    authentication protocol, the secure communication layer, the
    key-exchange protocol, ...) through their own constructor, and
    must implement ``run_test`` to return ``True`` when the swarm
    correctly detected/rejected the attack, ``False`` otherwise.
    """

    def __init__(self, name: str):
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @abstractmethod
    def run_test(self, leader, member=None):
        """Execute the attack scenario. Return True if SwarmAuth
        successfully detected/rejected the attack."""
        raise NotImplementedError


# ==================================================================
# UnauthorizedDroneTest
# ==================================================================

class UnauthorizedDroneTest(BaseAttackTest):
    """A rogue drone, never registered with the Base Station,
    attempts to join the swarm."""

    def __init__(self, base_station, authentication):
        super().__init__("Unauthorized Drone Access Test")
        self._base_station = base_station
        self._authentication = authentication

    # ==================================================
    # Create Unauthorized Drone
    # ==================================================

    def create_unauthorized_drone(self):

        attacker = Drone(drone_id="UAV-99", role="unauthorized")

        # Important:
        # The drone is NOT registered with the Base Station.
        attacker.authorized = False

        return attacker

    # ==================================================
    # Run Unauthorized Access Test
    # ==================================================

    def run_test(self, leader, member=None):

        print("\n")
        print("=" * 60)
        print("        UNAUTHORIZED DRONE ACCESS TEST")
        print("=" * 60)

        attacker = self.create_unauthorized_drone()

        print(
            f"\n[ATTACK] Unauthorized drone "
            f"{attacker.drone_id} attempting to join the swarm."
        )

        print(
            f"[1] {attacker.drone_id} -> "
            f"{leader.drone_id}: "
            "Join Request + Certificate"
        )

        # --------------------------------------------------
        # Verify attacker's certificate
        # --------------------------------------------------

        certificate_valid = self._authentication.verify_certificate(
            attacker
        )

        if certificate_valid:
            print(
                f"[X] Security failure: "
                f"{attacker.drone_id} was accepted."
            )
            attacker.authorized = True
            return False

        # --------------------------------------------------
        # Access denied
        # --------------------------------------------------

        attacker.authorized = False

        print(
            f"[2] {leader.drone_id}: "
            "Certificate verification failed."
        )

        print(
            f"[3] ACCESS DENIED: "
            f"{attacker.drone_id} is not authorized."
        )

        print("[+] Unauthorized Drone Test PASSED")

        return True


# ==================================================================
# ReplayAttackTest
# ==================================================================

class ReplayAttackTest(BaseAttackTest):
    """An attacker captures a legitimate encrypted packet and
    replays it, expecting nonce-based replay protection to reject
    it."""

    def __init__(self, secure_communication):
        super().__init__("Replay Attack Test")
        self._secure_communication = secure_communication

    # ==================================================
    # Run Replay Attack Test
    # ==================================================

    def run_test(self, leader, member=None):

        sender = leader
        receiver = member

        print("\n")
        print("=" * 60)
        print("             REPLAY ATTACK TEST")
        print("=" * 60)

        message = f"Mission command for {receiver.drone_id}"

        # --------------------------------------------------
        # 1. Send legitimate message
        # --------------------------------------------------

        print(
            f"\n[1] {sender.drone_id} -> "
            f"{receiver.drone_id}: "
            "Sending legitimate message."
        )

        packet = self._secure_communication.encrypt_message(
            sender, receiver, message
        )

        if packet is None:
            print("[X] Failed to create legitimate packet.")
            return False

        # Receiver processes the original message
        original_message = self._secure_communication.decrypt_message(
            receiver, packet
        )

        if original_message != message:
            print("[X] Legitimate message was rejected.")
            return False

        print("[+] Legitimate message accepted.")

        # --------------------------------------------------
        # 2. Attacker replays the same packet
        # --------------------------------------------------

        print("\n[2] Attacker captured the previous packet.")

        print(
            f"[3] Attacker -> {receiver.drone_id}: "
            "Replaying captured packet."
        )

        replayed_message = self._secure_communication.decrypt_message(
            receiver, packet
        )

        # --------------------------------------------------
        # 3. Verify replay rejection
        # --------------------------------------------------

        if replayed_message is None:
            print("[+] Replay packet rejected.")
            print("[+] Replay Attack Test PASSED.")
            return True

        print("[X] Replay packet was accepted.")
        print("[X] Replay Attack Test FAILED.")

        return False


# ==================================================================
# ImpersonationAttackTest
# ==================================================================

class ImpersonationAttackTest(BaseAttackTest):
    """An attacker claims the identity of a legitimate, registered
    drone using a copied certificate but a different ECC key
    pair."""

    def __init__(self, authentication):
        super().__init__("Impersonation Attack Test")
        self._authentication = authentication

    # ==================================================
    # Create Impersonating Drone
    # ==================================================

    def create_impersonating_drone(self, legitimate_drone):

        # The attacker claims the identity of a
        # legitimate registered drone.
        attacker = Drone(
            drone_id=legitimate_drone.drone_id,
            role="attacker",
        )

        # --------------------------------------------------
        # The attacker generates a DIFFERENT ECC key pair.
        # --------------------------------------------------

        attacker.private_key = ec.generate_private_key(ec.SECP256R1())
        attacker.public_key = attacker.private_key.public_key()

        # --------------------------------------------------
        # The attacker has obtained/copied the legitimate
        # certificate but does not possess the matching
        # private key.
        # --------------------------------------------------

        attacker.certificate = legitimate_drone.certificate

        attacker.authorized = False

        return attacker

    # ==================================================
    # Run Impersonation Attack Test
    # ==================================================

    def run_test(self, leader, member=None):

        legitimate_drone = member

        print("\n")
        print("=" * 70)
        print("              IMPERSONATION ATTACK TEST")
        print("=" * 70)

        print(
            f"\n[ATTACK] Attacker is attempting to "
            f"impersonate {legitimate_drone.drone_id}."
        )

        attacker = self.create_impersonating_drone(legitimate_drone)

        print(
            f"[1] Attacker -> {leader.drone_id}: "
            f"Join Request claiming identity "
            f"{attacker.drone_id}"
        )

        print(
            "[2] Attacker presents a copied legitimate certificate."
        )

        print(
            "[3] Attacker uses a different ECC public/private key pair."
        )

        # --------------------------------------------------
        # Certificate and identity verification
        # --------------------------------------------------

        certificate_valid = self._authentication.verify_certificate(
            attacker
        )

        if certificate_valid:
            print(
                "[X] Security failure: "
                "Impersonating drone passed certificate "
                "verification."
            )
            return False

        print(
            "[+] Impersonation detected during certificate verification."
        )

        # --------------------------------------------------
        # Full authentication attempt
        # --------------------------------------------------

        authenticated = self._authentication.mutual_authentication(
            leader, attacker
        )

        if authenticated:
            print(
                "[X] Security failure: "
                "Impersonating drone was authenticated."
            )
            return False

        print("[+] Impersonating drone was rejected.")
        print("[+] IMPERSONATION ATTACK TEST PASSED.")

        return True


# ==================================================================
# MITMAttackTest
# ==================================================================

class MITMAttackTest(BaseAttackTest):
    """
    Man-in-the-Middle Attack Test.

    IMPORTANT: this targets the ECDH KEY EXCHANGE phase
    (SecureKeyExchangeProtocol.establish_session), not the
    encrypted-message phase. It is a different attack from a replay
    attack or from tampering with an already encrypted message.

    Scenario:
    An attacker sits between the Leader and a Member during
    establish_session(). Instead of letting the real ephemeral ECDH
    public keys reach each other, the attacker substitutes its OWN
    ephemeral public keys on both sides, hoping to end up with two
    separate session keys: one shared with the Leader, one shared
    with the Member. If it succeeds, the attacker can transparently
    decrypt, read, and re-encrypt all traffic between them.

    - Against a plain (unsigned) key exchange: the ephemeral keys
      are exchanged with no binding to the drones' certified
      long-term identity, so the substitution succeeds silently.
    - Against the STS-secured SecureKeyExchangeProtocol: each side
      signs its ephemeral key with its certified long-term private
      key. The attacker cannot forge that signature over its own
      substituted key, so the substitution is detected and the
      session is rejected on both sides.
    """

    def __init__(self, key_exchange):
        super().__init__("MITM Attack Test")
        self._key_exchange = key_exchange

    # ==================================================
    # Is the protocol under test the STS-secured one?
    # ==================================================

    def _is_secure_protocol(self):
        return hasattr(self._key_exchange, "sign_ephemeral_key")

    # ==================================================
    # Run MITM Attack Test
    # ==================================================

    def run_test(self, leader, member=None):

        print("\n")
        print("=" * 70)
        print("              MAN-IN-THE-MIDDLE (MITM) ATTACK TEST")
        print("=" * 70)

        secure = self._is_secure_protocol()

        protocol_name = (
            "SecureKeyExchangeProtocol (STS)"
            if secure
            else "KeyExchangeProtocol (plain ECDH)"
        )

        print(
            f"\n[TARGET] Key exchange phase between "
            f"{leader.drone_id} <-> {member.drone_id}"
        )

        print(f"[TARGET] Protocol under test: {protocol_name}")

        print(
            "[ATTACK] Attacker positions itself between "
            "Leader and Member during ECDH key exchange."
        )

        # --------------------------------------------------
        # Step 1: Legitimate sides generate ephemeral keys
        # --------------------------------------------------

        leader_private, leader_public = (
            self._key_exchange.generate_ephemeral_key_pair()
        )

        member_private, member_public = (
            self._key_exchange.generate_ephemeral_key_pair()
        )

        print(
            f"[1] {leader.drone_id} & {member.drone_id}: "
            "Generated real ephemeral ECDH key pairs."
        )

        # --------------------------------------------------
        # Step 2: Attacker generates TWO of its own ephemeral
        #         key pairs (one per victim)
        # --------------------------------------------------

        attacker_priv_for_leader = ec.generate_private_key(ec.SECP256R1())
        attacker_pub_for_leader = attacker_priv_for_leader.public_key()

        attacker_priv_for_member = ec.generate_private_key(ec.SECP256R1())
        attacker_pub_for_member = attacker_priv_for_member.public_key()

        print(
            "[2] Attacker generated two rogue ephemeral key "
            "pairs (one to present to each victim)."
        )

        # --------------------------------------------------
        # Step 3: Attacker intercepts and substitutes the
        #         public keys in transit
        # --------------------------------------------------

        print(
            f"[3] Attacker intercepts {leader.drone_id} -> "
            f"{member.drone_id} and substitutes its own "
            "ephemeral public key."
        )

        print(
            f"[3] Attacker intercepts {member.drone_id} -> "
            f"{leader.drone_id} and substitutes its own "
            "ephemeral public key."
        )

        if secure:

            # ----------------------------------------------
            # SECURE PATH (STS)
            #
            # Real signatures are computed over the REAL
            # ephemeral keys. The attacker does not possess
            # leader.private_key or member.private_key, so it
            # cannot produce a valid signature over its own
            # substituted keys. It can only try to replay the
            # intercepted (valid) signature alongside its own
            # substituted key bytes - which will fail because
            # the signature was computed over different bytes.
            # ----------------------------------------------

            _, leader_real_signature = self._key_exchange.sign_ephemeral_key(
                leader, leader_public
            )

            _, member_real_signature = self._key_exchange.sign_ephemeral_key(
                member, member_public
            )

            attacker_bytes_for_member = attacker_pub_for_member.public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )

            attacker_bytes_for_leader = attacker_pub_for_leader.public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )

            print(
                "[4] Attacker cannot sign its rogue keys with "
                "the victims' certified private keys "
                "(does not possess them)."
            )

            print(
                "[4] Attacker replays the intercepted real "
                "signatures alongside its rogue key bytes "
                "as a best-effort forgery."
            )

            # Member tries to verify what it believes is the
            # Leader's ephemeral key, but it is actually the
            # attacker's substituted key + the leader's
            # ORIGINAL signature (bytes mismatch -> invalid).
            member_accepts = self._key_exchange.verify_ephemeral_key(
                leader, attacker_bytes_for_member, leader_real_signature
            )

            leader_accepts = self._key_exchange.verify_ephemeral_key(
                member, attacker_bytes_for_leader, member_real_signature
            )

            mitm_succeeded = member_accepts and leader_accepts

        else:

            # ----------------------------------------------
            # VULNERABLE PATH (plain ECDH, no signing)
            #
            # There is nothing binding the ephemeral public
            # keys to the certified long-term identities, so
            # the substitution is accepted unconditionally.
            # The attacker completes two independent ECDH
            # exchanges and ends up holding both session keys.
            # ----------------------------------------------

            print(
                "[4] Protocol does not bind ephemeral keys to "
                "certified identity -> substitution is not "
                "checked at all."
            )

            leader_shared_secret = self._key_exchange.derive_shared_secret(
                leader_private, attacker_pub_for_leader
            )

            attacker_shared_secret_with_leader = (
                attacker_priv_for_leader.exchange(ec.ECDH(), leader_public)
            )

            member_shared_secret = self._key_exchange.derive_shared_secret(
                member_private, attacker_pub_for_member
            )

            attacker_shared_secret_with_member = (
                attacker_priv_for_member.exchange(ec.ECDH(), member_public)
            )

            leader_session_key = self._key_exchange.derive_session_key(
                leader_shared_secret
            )

            attacker_leader_side_key = self._key_exchange.derive_session_key(
                attacker_shared_secret_with_leader
            )

            member_session_key = self._key_exchange.derive_session_key(
                member_shared_secret
            )

            attacker_member_side_key = self._key_exchange.derive_session_key(
                attacker_shared_secret_with_member
            )

            attacker_matches_leader = (
                leader_session_key == attacker_leader_side_key
            )

            attacker_matches_member = (
                member_session_key == attacker_member_side_key
            )

            mitm_succeeded = attacker_matches_leader and attacker_matches_member

            member_accepts = mitm_succeeded
            leader_accepts = mitm_succeeded

        # --------------------------------------------------
        # Result
        # --------------------------------------------------

        if mitm_succeeded:

            print(
                "\n[X] Security failure: the attacker "
                f"established a separate session key with "
                f"{leader.drone_id} AND a separate session "
                f"key with {member.drone_id}."
            )

            print(
                "[X] The attacker can transparently decrypt, "
                "read, and re-encrypt all traffic between "
                "them."
            )

            print(
                "\n[X] MITM ATTACK TEST FAILED "
                "(key exchange is vulnerable)."
            )

            return False

        print(
            f"\n[+] {member.drone_id}: rejected the attacker's "
            f"substituted ephemeral key "
            f"(signature invalid: {not member_accepts})."
        )

        print(
            f"[+] {leader.drone_id}: rejected the attacker's "
            f"substituted ephemeral key "
            f"(signature invalid: {not leader_accepts})."
        )

        print(
            "[+] Ephemeral-key substitution detected before "
            "any shared secret was derived."
        )

        print(
            "\n[+] MITM ATTACK TEST PASSED "
            "(key exchange is protected)."
        )

        return True
