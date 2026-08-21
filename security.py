"""
SwarmAuth - Security Layer
============================

Consolidates the three cryptographic protocols used by the swarm:

    - AuthenticationProtocol     : certificate-based mutual
                                    challenge/response authentication.
    - SecureKeyExchangeProtocol  : Station-to-Station (STS) secured
                                    ephemeral ECDH key exchange.
    - SecureCommunication        : AES-GCM authenticated encryption
                                    for drone-to-drone messaging.

Abstraction & Encapsulation
----------------------------
Each class hides the low-level cryptography (X.509 verification,
ECDSA signing, ECDH, AES-GCM) behind a small set of clean public
methods. Internal, security-sensitive state - such as the set of
already-seen nonces used for replay protection - is stored in a
name-mangled private attribute and is never exposed directly.
"""

import hashlib
import os
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from cryptography.x509.oid import NameOID


# ==================================================================
# AuthenticationProtocol
# ==================================================================

class AuthenticationProtocol:
    """
    Certificate-based mutual authentication between a Leader and a
    Member drone, using a nonce challenge/response scheme layered
    on top of X.509 certificate verification.
    """

    def __init__(self, base_station):
        self._base_station = base_station

    @property
    def base_station(self):
        return self._base_station

    # ==================================================
    # Certificate Verification
    # ==================================================

    def verify_certificate(self, drone):

        certificate = drone.certificate

        # ==================================================
        # 1. Certificate existence
        # ==================================================

        if certificate is None:
            print(f"[AUTH] {drone.drone_id}: Certificate not found.")
            return False

        # ==================================================
        # 2. Check Base Station registration
        # ==================================================

        registered_drone = self._base_station.registered_drones.get(
            drone.drone_id
        )

        if registered_drone is None:
            print(
                f"[AUTH] {drone.drone_id}: "
                "Drone is not registered with the Base Station."
            )
            return False

        try:
            # ==================================================
            # 3. Check certificate validity period
            # ==================================================

            now = time.time()

            not_before = certificate.not_valid_before_utc.timestamp()
            not_after = certificate.not_valid_after_utc.timestamp()

            if not (not_before <= now <= not_after):
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Certificate is expired or not yet valid."
                )
                return False

            # ==================================================
            # 4. Verify certificate issuer
            # ==================================================

            issuer_name = certificate.issuer.rfc4514_string()
            expected_issuer = self._base_station.station_id

            if issuer_name != f"CN={expected_issuer}":
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Invalid certificate issuer."
                )
                return False

            # ==================================================
            # 5. Verify certificate signature
            # ==================================================

            self._base_station.public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                ec.ECDSA(certificate.signature_hash_algorithm),
            )

            # ==================================================
            # 6. Verify certificate identity
            # ==================================================

            common_name_attributes = (
                certificate.subject.get_attributes_for_oid(
                    NameOID.COMMON_NAME
                )
            )

            if not common_name_attributes:
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Certificate does not contain a Common Name."
                )
                return False

            common_name = common_name_attributes[0].value

            if common_name != drone.drone_id:
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Certificate identity mismatch."
                )
                return False

            # ==================================================
            # 7. Verify certificate public key
            #    matches the drone public key
            # ==================================================

            certificate_public_key = certificate.public_key()

            if drone.public_key is None:
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Drone public key not found."
                )
                return False

            certificate_key_bytes = certificate_public_key.public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )

            drone_key_bytes = drone.public_key.public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )

            if certificate_key_bytes != drone_key_bytes:
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Certificate public key does not "
                    "match drone public key."
                )
                return False

            # ==================================================
            # 8. Verify public key against the trusted
            #    Base Station registration
            # ==================================================

            registered_key_bytes = (
                registered_drone.public_key.public_bytes(
                    Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                )
            )

            if drone_key_bytes != registered_key_bytes:
                print(
                    f"[AUTH] {drone.drone_id}: "
                    "Public key does not match the "
                    "trusted Base Station record."
                )
                return False

            # ==================================================
            # Certificate verification successful
            # ==================================================

            print(
                f"[AUTH] {drone.drone_id}: "
                "Certificate and identity verified."
            )

            return True

        except InvalidSignature:
            print(
                f"[AUTH] {drone.drone_id}: "
                "Invalid certificate signature."
            )
            return False

        except Exception as error:
            print(
                f"[AUTH] {drone.drone_id}: "
                f"Certificate verification failed: {error}"
            )
            return False

    # ==================================================
    # Generate Random Nonce
    # ==================================================

    def generate_challenge(self):
        return secrets.token_bytes(32)

    # ==================================================
    # Sign Challenge
    # ==================================================

    def sign_challenge(self, drone, nonce):
        return drone.private_key.sign(nonce, ec.ECDSA(hashes.SHA256()))

    # ==================================================
    # Verify Signed Challenge
    # ==================================================

    def verify_response(self, drone, nonce, signature):
        try:
            drone.public_key.verify(
                signature, nonce, ec.ECDSA(hashes.SHA256())
            )
            return True
        except InvalidSignature:
            return False

    # ==================================================
    # Member Authentication
    # ==================================================

    def authenticate_member(self, leader, member):
        print("\n" + "-" * 60)
        print(
            f"[AUTH] Member Authentication: "
            f"{member.drone_id} -> {leader.drone_id}"
        )
        print("-" * 60)

        # --------------------------------------------------
        # Step 1: Member sends Join Request + Certificate
        # --------------------------------------------------

        print(
            f"[1] {member.drone_id} -> {leader.drone_id}: "
            "Join Request + Certificate"
        )

        # Leader verifies Member certificate
        if not self.verify_certificate(member):
            print(f"[X] Leader rejected {member.drone_id}.")
            return False

        print(f"[2] {leader.drone_id}: Member certificate verified.")

        # --------------------------------------------------
        # Step 2: Leader generates challenge
        # --------------------------------------------------

        leader_nonce = self.generate_challenge()

        print(
            f"[3] {leader.drone_id} -> {member.drone_id}: "
            "Nonce Challenge"
        )

        # --------------------------------------------------
        # Step 3: Member signs challenge
        # --------------------------------------------------

        member_signature = self.sign_challenge(member, leader_nonce)

        print(
            f"[4] {member.drone_id} -> {leader.drone_id}: "
            "Signed Challenge Response"
        )

        # --------------------------------------------------
        # Step 4: Leader verifies Member response
        # --------------------------------------------------

        if not self.verify_response(member, leader_nonce, member_signature):
            print(
                f"[X] Leader rejected "
                f"{member.drone_id}'s response."
            )
            return False

        print(f"[5] {leader.drone_id}: Member signature verified.")

        return True

    # ==================================================
    # Leader Authentication
    # ==================================================

    def authenticate_leader(self, leader, member):
        # --------------------------------------------------
        # Step 6: Leader sends certificate
        # --------------------------------------------------

        print(
            f"[6] {leader.drone_id} -> "
            f"{member.drone_id}: Leader Certificate"
        )

        # Member verifies Leader certificate
        if not self.verify_certificate(leader):
            print(
                f"[X] {member.drone_id} rejected "
                f"{leader.drone_id}."
            )
            return False

        print(f"[7] {member.drone_id}: Leader certificate verified.")

        # --------------------------------------------------
        # Step 8: Member generates challenge
        # --------------------------------------------------

        member_nonce = self.generate_challenge()

        print(
            f"[8] {member.drone_id} -> "
            f"{leader.drone_id}: Nonce Challenge"
        )

        # --------------------------------------------------
        # Step 9: Leader signs Member's challenge
        # --------------------------------------------------

        leader_signature = self.sign_challenge(leader, member_nonce)

        print(
            f"[9] {leader.drone_id} -> "
            f"{member.drone_id}: Signed Challenge Response"
        )

        # --------------------------------------------------
        # Step 10: Member verifies Leader response
        # --------------------------------------------------

        if not self.verify_response(leader, member_nonce, leader_signature):
            print(
                f"[X] {member.drone_id} rejected "
                f"{leader.drone_id}'s response."
            )
            return False

        print(f"[10] {member.drone_id}: Leader signature verified.")

        return True

    # ==================================================
    # Complete Mutual Authentication
    # ==================================================

    def mutual_authentication(self, leader, member):
        start_time = time.perf_counter()

        print("\n" + "=" * 60)
        print(
            f"[AUTH] Mutual Authentication: "
            f"{member.drone_id} <-> {leader.drone_id}"
        )
        print("=" * 60)

        # --------------------------------------------------
        # Phase 1: Member authenticates to Leader
        # --------------------------------------------------

        member_authenticated = self.authenticate_member(leader, member)

        if not member_authenticated:
            member.authorized = False
            print(
                f"[X] Mutual Authentication FAILED "
                f"for {member.drone_id}"
            )
            return False

        # --------------------------------------------------
        # Phase 2: Leader authenticates to Member
        # --------------------------------------------------

        leader_authenticated = self.authenticate_leader(leader, member)

        if not leader_authenticated:
            member.authorized = False
            print(
                f"[X] Mutual Authentication FAILED "
                f"for {member.drone_id}"
            )
            return False

        # --------------------------------------------------
        # Both sides authenticated successfully
        # --------------------------------------------------

        member.authorized = True

        elapsed_time = time.perf_counter() - start_time

        print(f"[+] Mutual Authentication SUCCESS for {member.drone_id}")
        print(f"[TIME] Authentication time: {elapsed_time * 1000:.3f} ms")

        return True


# ==================================================================
# SecureKeyExchangeProtocol
# ==================================================================

class SecureKeyExchangeProtocol:
    """
    Station-to-Station (STS) secured ECDH key exchange.

    Each side signs its own EPHEMERAL public key with its
    LONG-TERM certified private key (the same key that is bound to
    the drone's certificate and used during mutual authentication)
    before sending it.

    The peer verifies that signature with the sender's certified
    public key BEFORE deriving any shared secret.

    An attacker positioned in the middle can still forward or drop
    packets, but cannot forge a valid signature over its own
    substituted ephemeral key, because it does not possess the
    victim's long-term private key. This binds the ephemeral ECDH
    keys to the already-authenticated identities and closes the
    MITM key-substitution gap in a plain (unsigned) ECDH exchange.
    """

    def __init__(self):
        pass

    # ==================================================
    # Generate Temporary ECDH Key Pair
    # ==================================================

    def generate_ephemeral_key_pair(self):
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        return private_key, public_key

    # ==================================================
    # Sign an Ephemeral Public Key with the Long-Term
    # (Certified) Private Key
    # ==================================================

    def sign_ephemeral_key(self, drone, ephemeral_public_key):
        ephemeral_bytes = ephemeral_public_key.public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
        signature = drone.private_key.sign(
            ephemeral_bytes, ec.ECDSA(hashes.SHA256())
        )
        return ephemeral_bytes, signature

    # ==================================================
    # Verify a Signed Ephemeral Public Key
    # ==================================================

    def verify_ephemeral_key(self, sender, ephemeral_bytes, signature):
        """
        Verifies the signature using the SENDER's certified
        long-term public key (drone.public_key), which is the same
        key bound to the drone's certificate and already checked
        during mutual authentication.
        """
        try:
            sender.public_key.verify(
                signature, ephemeral_bytes, ec.ECDSA(hashes.SHA256())
            )
            return True
        except InvalidSignature:
            return False

    # ==================================================
    # Derive Shared Secret
    # ==================================================

    def derive_shared_secret(self, private_key, peer_public_key):
        return private_key.exchange(ec.ECDH(), peer_public_key)

    # ==================================================
    # Derive Session Key
    # ==================================================

    def derive_session_key(self, shared_secret):
        return hashlib.sha256(shared_secret).digest()

    # ==================================================
    # Establish Secure Session (STS)
    # ==================================================

    def establish_session(self, leader, member):

        print("\n" + "-" * 60)
        print(
            f"[STS-KEY] Establishing STS-secured session: "
            f"{member.drone_id} <-> "
            f"{leader.drone_id}"
        )
        print("-" * 60)

        # --------------------------------------------------
        # Step 1: Both sides generate temporary ECDH keys
        # --------------------------------------------------

        leader_private, leader_public = self.generate_ephemeral_key_pair()
        print(
            f"[1] {leader.drone_id}: Generated temporary ECDH key pair."
        )

        member_private, member_public = self.generate_ephemeral_key_pair()
        print(
            f"[2] {member.drone_id}: Generated temporary ECDH key pair."
        )

        # --------------------------------------------------
        # Step 2: Both sides SIGN their ephemeral public key
        #         with their long-term certified private key
        # --------------------------------------------------

        leader_eph_bytes, leader_eph_signature = self.sign_ephemeral_key(
            leader, leader_public
        )

        member_eph_bytes, member_eph_signature = self.sign_ephemeral_key(
            member, member_public
        )

        print(
            f"[3] {leader.drone_id} & {member.drone_id}: "
            "Ephemeral public keys signed with certified "
            "long-term private keys."
        )

        # --------------------------------------------------
        # Step 3: Exchange (signed) public keys and verify
        #         BEFORE deriving any secret
        # --------------------------------------------------

        member_accepts_leader_key = self.verify_ephemeral_key(
            leader, leader_eph_bytes, leader_eph_signature
        )

        leader_accepts_member_key = self.verify_ephemeral_key(
            member, member_eph_bytes, member_eph_signature
        )

        if not member_accepts_leader_key:
            print(
                f"[X] {member.drone_id}: "
                f"Signature on {leader.drone_id}'s ephemeral "
                "key is INVALID. Rejecting session "
                "(possible MITM)."
            )
            return False

        if not leader_accepts_member_key:
            print(
                f"[X] {leader.drone_id}: "
                f"Signature on {member.drone_id}'s ephemeral "
                "key is INVALID. Rejecting session "
                "(possible MITM)."
            )
            return False

        print(
            f"[4] {leader.drone_id} <-> {member.drone_id}: "
            "Ephemeral public key signatures verified."
        )

        # --------------------------------------------------
        # Step 4: Derive shared secret only after the
        #         ephemeral keys are proven authentic
        # --------------------------------------------------

        leader_shared_secret = self.derive_shared_secret(
            leader_private, member_public
        )

        member_shared_secret = self.derive_shared_secret(
            member_private, leader_public
        )

        if leader_shared_secret != member_shared_secret:
            print("[X] Shared secret mismatch.")
            return False

        print("[5] Shared secret established successfully.")

        # --------------------------------------------------
        # Step 5: Derive session keys
        # --------------------------------------------------

        leader_session_key = self.derive_session_key(leader_shared_secret)
        member_session_key = self.derive_session_key(member_shared_secret)

        if leader_session_key != member_session_key:
            print("[X] Session key mismatch.")
            return False

        # --------------------------------------------------
        # Step 6: Store session key PER PEER
        # --------------------------------------------------

        leader.set_session_key(member.drone_id, leader_session_key)
        member.set_session_key(leader.drone_id, member_session_key)

        print("[6] Session key derived and stored on both sides.")
        print(
            f"[+] STS-secured session established: "
            f"{member.drone_id} <-> "
            f"{leader.drone_id}"
        )

        return True


# ==================================================================
# SecureCommunication
# ==================================================================

class SecureCommunication:
    """
    AES-GCM authenticated encryption for drone-to-drone messaging,
    with built-in replay protection.

    The set of already-processed nonces is kept fully private
    (name-mangled) since it is internal replay-detection state that
    no other module needs - or should be able - to read or modify
    directly.
    """

    def __init__(self):
        # Store successfully processed nonces.
        # Used to detect replayed packets.
        self.__used_nonces = set()

    # ==================================================
    # Get Session Key
    # ==================================================

    def get_session_key(self, sender, receiver):
        session_key = sender.get_session_key(receiver.drone_id)

        if session_key is None:
            print(
                f"[COMM] No session key exists between "
                f"{sender.drone_id} and "
                f"{receiver.drone_id}."
            )
            return None

        return session_key

    # ==================================================
    # Encrypt Message
    # ==================================================

    def encrypt_message(self, sender, receiver, message):

        # Get the session key specifically for this
        # sender-receiver pair.
        session_key = self.get_session_key(sender, receiver)

        if session_key is None:
            return None

        # Generate a fresh 96-bit AES-GCM nonce.
        nonce = os.urandom(12)

        # Create AES-GCM cipher.
        aes = AESGCM(session_key)

        # Additional Authenticated Data.
        #
        # AAD is not encrypted, but it is authenticated.
        # This prevents changing the sender or receiver
        # information without detection.
        aad = f"{sender.drone_id}|{receiver.drone_id}".encode()

        # Encrypt and authenticate the message.
        ciphertext = aes.encrypt(nonce, message.encode(), aad)

        return {
            "sender": sender.drone_id,
            "receiver": receiver.drone_id,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "aad": aad,
        }

    # ==================================================
    # Decrypt Message
    # ==================================================

    def decrypt_message(self, receiver, packet):

        sender_id = packet["sender"]
        receiver_id = packet["receiver"]

        # --------------------------------------------------
        # Verify packet destination
        # --------------------------------------------------

        if receiver_id != receiver.drone_id:
            print("[SECURITY] Packet destination mismatch.")
            return None

        # --------------------------------------------------
        # Get session key for this communication pair
        # --------------------------------------------------

        session_key = receiver.get_session_key(sender_id)

        if session_key is None:
            print(
                f"[COMM] No session key exists between "
                f"{sender_id} and "
                f"{receiver.drone_id}."
            )
            return None

        nonce = packet["nonce"]

        # --------------------------------------------------
        # Replay Attack Protection
        # --------------------------------------------------

        if nonce in self.__used_nonces:
            print(
                f"[SECURITY] Replay detected: "
                f"previously used nonce from "
                f"{sender_id}."
            )
            return None

        try:
            # Create AES-GCM cipher using the
            # receiver's session key.
            aes = AESGCM(session_key)

            # Decrypt and verify authentication tag.
            plaintext = aes.decrypt(
                nonce, packet["ciphertext"], packet["aad"]
            )

            # --------------------------------------------------
            # Verify sender/receiver AAD
            # --------------------------------------------------

            expected_aad = f"{sender_id}|{receiver.drone_id}".encode()

            if packet["aad"] != expected_aad:
                print("[SECURITY] Packet identity verification failed.")
                return None

            # --------------------------------------------------
            # Store nonce only after successful verification
            # --------------------------------------------------

            self.__used_nonces.add(nonce)

            return plaintext.decode()

        except Exception:
            print(
                f"[SECURITY] Message authentication "
                f"or decryption failed for "
                f"{receiver.drone_id}."
            )
            return None

    # ==================================================
    # Send Secure Message
    # ==================================================

    def send_message(self, sender, receiver, message):

        print("\n" + "-" * 60)
        print(
            f"[COMM] Secure Communication: "
            f"{sender.drone_id} -> "
            f"{receiver.drone_id}"
        )
        print("-" * 60)

        print(f"[1] Plaintext message: {message}")

        start_time = time.perf_counter()

        # --------------------------------------------------
        # Encrypt
        # --------------------------------------------------

        packet = self.encrypt_message(sender, receiver, message)

        if packet is None:
            print("[X] Message encryption failed.")
            return False

        print("[2] Message encrypted using AES-GCM.")
        print(
            f"[3] Encrypted data length: "
            f"{len(packet['ciphertext'])} bytes"
        )

        # --------------------------------------------------
        # Simulate secure transmission
        # --------------------------------------------------

        print(
            f"[4] {sender.drone_id} -> "
            f"{receiver.drone_id}: "
            "Encrypted message transmitted."
        )

        # --------------------------------------------------
        # Decrypt
        # --------------------------------------------------

        decrypted_message = self.decrypt_message(receiver, packet)

        if decrypted_message is None:
            print("[X] Message authentication/decryption failed.")
            return False

        # --------------------------------------------------
        # Verify plaintext
        # --------------------------------------------------

        if decrypted_message != message:
            print("[X] Message integrity verification failed.")
            return False

        elapsed_time = time.perf_counter() - start_time

        print(f"[5] {receiver.drone_id}: Message decrypted successfully.")
        print(f"[6] {receiver.drone_id}: Message integrity verified.")
        print("[+] Secure communication SUCCESS")
        print(f"[TIME] Communication time: {elapsed_time * 1000:.3f} ms")

        return True
