import time
import csv
import os
from cryptography.hazmat.primitives.serialization import Encoding
from models import Drone, BaseStation
from security import (
    AuthenticationProtocol,
    SecureKeyExchangeProtocol,
    SecureCommunication,
)
from attacks import (
    UnauthorizedDroneTest,
    ReplayAttackTest,
    ImpersonationAttackTest,
)
from simulation import MetricsCollector


class TrafficEvaluator:

    def __init__(self):

        self.metrics = MetricsCollector()

        # ==================================================
        # Baseline Measurements
        # ==================================================

        self.baseline_latencies = []

        self.baseline_packets_sent = 0
        self.baseline_packets_delivered = 0

        # ==================================================
        # Secure Measurements
        # ==================================================

        self.secure_latencies = []

        self.secure_packets_sent = 0
        self.secure_packets_delivered = 0

    # ==================================================
    # Create Swarm
    # ==================================================

    def create_swarm(self):

        base_station = BaseStation("BS-01")

        leader = Drone(
            drone_id="UAV-01",
            role="leader"
        )

        base_station.register_drone(
            leader
        )

        members = []

        for number in range(2, 11):

            member = Drone(
                drone_id=f"UAV-{number:02d}",
                role="member"
            )

            base_station.register_drone(
                member
            )

            members.append(member)

        return (
            base_station,
            leader,
            members
        )

    # ==================================================
    # Baseline Communication
    # Without Authentication
    # ==================================================

    def run_baseline(
        self,
        leader,
        members
    ):

        print("\n")
        print("=" * 70)
        print("             BASELINE COMMUNICATION")
        print("             WITHOUT AUTHENTICATION")
        print("=" * 70)

        for member in members:

            message = (
                f"Mission update for "
                f"{member.drone_id}"
            )

            message_size = len(
                message.encode("utf-8")
            )

            # ------------------------------------------
            # Measure direct message processing
            # ------------------------------------------

            start = time.perf_counter()

            transmitted_message = message

            received_message = (
                transmitted_message
            )

            delivered = (
                received_message == message
            )

            elapsed = (
                time.perf_counter()
                - start
            ) * 1000

            # ------------------------------------------
            # Record latency
            # ------------------------------------------

            self.baseline_latencies.append(
                elapsed
            )

            # ------------------------------------------
            # Record packet
            # ------------------------------------------

            self.baseline_packets_sent += 1

            if delivered:
                self.baseline_packets_delivered += 1

            # ------------------------------------------
            # Record communication bytes
            # ------------------------------------------

            self.metrics.record_baseline_communication(
                message_size
            )

        baseline_pdr = self._calculate_pdr(
            self.baseline_packets_delivered,
            self.baseline_packets_sent
        )

        print(
            f"[BASELINE] Packets sent: "
            f"{self.baseline_packets_sent}"
        )

        print(
            f"[BASELINE] Packets delivered: "
            f"{self.baseline_packets_delivered}"
        )

        print(
            f"[BASELINE] Communication bytes: "
            f"{self.metrics.baseline_bytes}"
        )

        print(
            f"[BASELINE] PDR: "
            f"{baseline_pdr:.2f}%"
        )

    # ==================================================
    # Secure Communication
    # With SwarmAuth
    # ==================================================

    def run_secure_communication(
        self,
        authentication,
        key_exchange,
        secure_communication,
        leader,
        members
    ):

        print("\n")
        print("=" * 70)
        print("              SECURE COMMUNICATION")
        print("              WITH SWARMAUTH")
        print("=" * 70)

        authenticated = 0

        for member in members:

            # ==================================================
            # Authentication
            # ==================================================

            auth_start = time.perf_counter()

            auth_result = (
                authentication.mutual_authentication(
                    leader,
                    member
                )
            )

            auth_latency = (
                time.perf_counter()
                - auth_start
            ) * 1000

            self.metrics.record_authentication(
                auth_result,
                auth_latency
            )

            if not auth_result:

                continue

            authenticated += 1

            auth_overhead = (
                self.calculate_authentication_overhead(
                    leader,
                    member,
                    authentication
                    )
                    )
            self.metrics.record_authentication_overhead(
                auth_overhead
                )

            # ==================================================
            # ECDH Session Establishment
            # ==================================================

            key_exchange.establish_session(
                leader,
                member
            )

            # ==================================================
            # Secure Message
            # ==================================================

            message = (
                f"Mission update for "
                f"{member.drone_id}"
            )

            start = time.perf_counter()

            packet = (
                secure_communication.encrypt_message(
                    leader,
                    member,
                    message
                )
            )

            if packet is None:

                self.secure_packets_sent += 1

                elapsed = (
                    time.perf_counter()
                    - start
                ) * 1000

                self.secure_latencies.append(
                    elapsed
                )

                continue

            # ==================================================
            # Packet Size
            # ==================================================

            packet_size = (
                len(
                    packet["sender"].encode(
                        "utf-8"
                    )
                )
                +
                len(
                    packet["receiver"].encode(
                        "utf-8"
                    )
                )
                +
                len(
                    packet["nonce"]
                )
                +
                len(
                    packet["ciphertext"]
                )
                +
                len(
                    packet["aad"]
                )
            )

            # ==================================================
            # Send Packet
            # ==================================================

            self.secure_packets_sent += 1

            # ==================================================
            # Receiver Decrypts Packet
            # ==================================================

            decrypted = (
                secure_communication.decrypt_message(
                    member,
                    packet
                )
            )

            elapsed = (
                time.perf_counter()
                - start
            ) * 1000

            self.secure_latencies.append(
                elapsed
            )

            # ==================================================
            # Delivery Verification
            # ==================================================

            delivered = (
                decrypted == message
            )

            if delivered:

                self.secure_packets_delivered += 1

            # ==================================================
            # Record Metrics
            # ==================================================

            if delivered:

                self.metrics.record_packet(
                    True
                )

            else:

                self.metrics.record_packet(
                    False
                )

            self.metrics.record_secure_communication(
                packet_size
            )

        secure_pdr = self._calculate_pdr(
            self.secure_packets_delivered,
            self.secure_packets_sent
        )

        print(
            f"[SECURE] Authenticated drones: "
            f"{authenticated}/{len(members)}"
        )

        print(
            f"[SECURE] Packets sent: "
            f"{self.secure_packets_sent}"
        )

        print(
            f"[SECURE] Packets delivered: "
            f"{self.secure_packets_delivered}"
        )

        print(
            f"[SECURE] Communication bytes: "
            f"{self.metrics.secure_bytes}"
        )

        print(
            f"[SECURE] PDR: "
            f"{secure_pdr:.2f}%"
        )

    # ==================================================
    # Attack Evaluation
    # ==================================================

    def run_attacks(
        self,
        base_station,
        authentication,
        secure_communication,
        leader,
        members
    ):

        print("\n")
        print("=" * 70)
        print("                 ATTACK EVALUATION")
        print("=" * 70)

        # ==================================================
        # Unauthorized Node Injection
        # ==================================================

        unauthorized_test = (
            UnauthorizedDroneTest(
                base_station,
                authentication
            )
        )

        unauthorized_result = (
            unauthorized_test.run_test(
                leader
            )
        )

        self.metrics.record_attack(
            unauthorized_result
        )

        # ==================================================
        # Replay Attack
        # ==================================================

        replay_test = (
            ReplayAttackTest(
                secure_communication
            )
        )

        replay_result = (
            replay_test.run_test(
                leader,
                members[0]
            )
        )

        self.metrics.record_attack(
            replay_result
        )

        # ==================================================
        # Impersonation Attack
        # ==================================================

        impersonation_test = (
            ImpersonationAttackTest(
                authentication
            )
        )

        impersonation_result = (
            impersonation_test.run_test(
                leader,
                members[0]
            )
        )

        self.metrics.record_attack(
            impersonation_result
        )

        # ==================================================
        # Attack Results
        # ==================================================

        print("\n")

        print(
            f"Unauthorized Node Detection : "
            f"{'DETECTED' if unauthorized_result else 'FAILED'}"
        )

        print(
            f"Replay Attack Detection     : "
            f"{'DETECTED' if replay_result else 'FAILED'}"
        )

        print(
            f"Impersonation Detection     : "
            f"{'DETECTED' if impersonation_result else 'FAILED'}"
        )

    # ==================================================
    # Packet Delivery Ratio
    # ==================================================

    @staticmethod
    def _calculate_pdr(
        delivered,
        sent
    ):

        if sent == 0:
            return 0.0

        return (
            delivered
            / sent
        ) * 100

    # ==================================================
    # Average
    # ==================================================

    @staticmethod
    def _average(values):

        if not values:
            return 0.0

        return sum(values) / len(values)

    # ==================================================
    # Before / After Authentication
    # ==================================================

    def display_comparison(self):

        baseline_latency = (
            self._average(
                self.baseline_latencies
            )
        )

        secure_latency = (
            self._average(
                self.secure_latencies
            )
        )

        baseline_pdr = (
            self._calculate_pdr(
                self.baseline_packets_delivered,
                self.baseline_packets_sent
            )
        )

        secure_pdr = (
            self._calculate_pdr(
                self.secure_packets_delivered,
                self.secure_packets_sent
            )
        )

        overhead_bytes = (
            self.metrics.communication_overhead_bytes()
        )

        overhead_percentage = (
            self.metrics.communication_overhead_percentage()
        )

        print("\n")
        print("=" * 70)
        print("              BEFORE / AFTER COMPARISON")
        print("=" * 70)

        print(
            f"{'Metric':<35}"
            f"{'Without Auth':>15}"
            f"{'With SwarmAuth':>18}"
        )

        print("-" * 70)

        print(
            f"{'Average Communication Latency':<35}"
            f"{baseline_latency:>15.4f}"
            f"{secure_latency:>18.4f}"
        )

        print(
            f"{'Packet Delivery Ratio (%)':<35}"
            f"{baseline_pdr:>15.2f}"
            f"{secure_pdr:>18.2f}"
        )

        print(
            f"{'Communication Bytes':<35}"
            f"{self.metrics.baseline_bytes:>15}"
            f"{self.metrics.secure_bytes:>18}"
        )

        print("-" * 70)

        print(
            f"Additional communication bytes: "
            f"{overhead_bytes} bytes"
        )

        print(
            f"Communication overhead: "
            f"{overhead_percentage:.2f}%"
        )

        print(
            "Note: baseline latency represents direct "
            "message-processing time, while secure latency "
            "includes encryption and decryption processing."
        )

    # ==================================================
    # Export CSV
    # ==================================================

    def export_results(
        self,
        filename="traffic_results.csv"
    ):

        results = (
            self.metrics.get_results()
        )

        baseline_latency = (
            self._average(
                self.baseline_latencies
            )
        )

        secure_latency = (
            self._average(
                self.secure_latencies
            )
        )

        baseline_pdr = (
            self._calculate_pdr(
                self.baseline_packets_delivered,
                self.baseline_packets_sent
            )
        )

        secure_pdr = (
            self._calculate_pdr(
                self.secure_packets_delivered,
                self.secure_packets_sent
            )
        )

        with open(
            filename,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Metric",
                "Value",
                "Unit"
            ])

            writer.writerow([
                "Authentication Success Rate",
                results[
                    "Authentication Success Rate"
                ],
                "%"
            ])

            writer.writerow([
                "Average Authentication Latency",
                results[
                    "Average Authentication Latency"
                ],
                "ms"
            ])

            writer.writerow([
                "Baseline Communication Bytes",
                self.metrics.baseline_bytes,
                "bytes"
            ])

            writer.writerow([
                "Secure Communication Bytes",
                self.metrics.secure_bytes,
                "bytes"
            ])

            writer.writerow([
                "Authentication Communication Overhead",
                results[
                    "Authentication Communication Overhead"
                ],
                "bytes"
            ])

            writer.writerow([
                "Communication Overhead Percentage",
                results[
                    "Communication Overhead Percentage"
                ],
                "%"
            ])

            writer.writerow([
                "Packet Delivery Ratio",
                results[
                    "Packet Delivery Ratio"
                ],
                "%"
            ])

            writer.writerow([
                "Attack Detection Rate",
                results[
                    "Attack Detection Rate"
                ],
                "%"
            ])

            writer.writerow([
                "Baseline Communication Latency",
                round(
                    baseline_latency,
                    4
                ),
                "ms"
            ])

            writer.writerow([
                "Secure Communication Latency",
                round(
                    secure_latency,
                    4
                ),
                "ms"
            ])

            writer.writerow([
                "Baseline PDR",
                round(
                    baseline_pdr,
                    2
                ),
                "%"
            ])

            writer.writerow([
                "Secure PDR",
                round(
                    secure_pdr,
                    2
                ),
                "%"
            ])

        print(
            f"\n[RESULTS] Results exported to: "
            f"{os.path.abspath(filename)}"
        )

    # ==================================================
    # Main Evaluation
    # ==================================================

    def run(self):

        # ==================================================
        # Create Swarm
        # ==================================================

        (
            base_station,
            leader,
            members
        ) = self.create_swarm()

        # ==================================================
        # Create Security Components
        # ==================================================

        authentication = (
            AuthenticationProtocol(
                base_station
            )
        )

        key_exchange = (
            SecureKeyExchangeProtocol()
        )

        secure_communication = (
            SecureCommunication()
        )

        # ==================================================
        # 1. Baseline
        # ==================================================

        self.run_baseline(
            leader,
            members
        )

        # ==================================================
        # 2. Secure Operation
        # ==================================================

        self.run_secure_communication(
            authentication,
            key_exchange,
            secure_communication,
            leader,
            members
        )

        # ==================================================
        # 3. Attack Evaluation
        # ==================================================

        self.run_attacks(
            base_station,
            authentication,
            secure_communication,
            leader,
            members
        )

        # ==================================================
        # 4. Security Metrics
        # ==================================================

        self.metrics.display_results()

        # ==================================================
        # 5. Before / After Comparison
        # ==================================================

        self.display_comparison()

        # ==================================================
        # 6. Export Results
        # ==================================================

        self.export_results()




            # ==================================================
    # Authentication Communication Overhead
    # ==================================================

    def calculate_authentication_overhead(
        self,
        leader,
        member,
        authentication
    ):

        # --------------------------------------------------
        # Certificate sizes
        # --------------------------------------------------

        member_certificate = (
            member.certificate.public_bytes(
                encoding=Encoding.DER
            )
        )

        leader_certificate = (
            leader.certificate.public_bytes(
                encoding=Encoding.DER
            )
        )

        # --------------------------------------------------
        # Generate the same type of authentication data
        # --------------------------------------------------

        member_nonce = (
            authentication.generate_challenge()
        )

        leader_nonce = (
            authentication.generate_challenge()
        )

        member_signature = (
            authentication.sign_challenge(
                member,
                leader_nonce
            )
        )

        leader_signature = (
            authentication.sign_challenge(
                leader,
                member_nonce
            )
        )

        # --------------------------------------------------
        # Total authentication communication
        #
        # Member Certificate
        # + Leader Certificate
        # + Leader Challenge
        # + Member Signature
        # + Member Challenge
        # + Leader Signature
        # --------------------------------------------------

        total_bytes = (
            len(member_certificate)
            +
            len(leader_certificate)
            +
            len(leader_nonce)
            +
            len(member_signature)
            +
            len(member_nonce)
            +
            len(leader_signature)
        )

        return total_bytes


    

def main():

    evaluator = TrafficEvaluator()

    evaluator.run()


if __name__ == "__main__":
    main()