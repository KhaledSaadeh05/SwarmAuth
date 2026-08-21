import time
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
    MITMAttackTest,
)
from simulation import LeaderElection, PerformanceEvaluator
from config import (BASE_STATION_ID, LEADER_DRONE_ID, NUM_MEMBER_DRONES)


def main():

    print("=" * 70)
    print("                    SwarmAuth Simulation")
    print("=" * 70)

    # ==================================================
    # 1. Create Base Station
    # ==================================================

    base_station = BaseStation(
        BASE_STATION_ID
    )

    print("\n[BS] Base Station initialized.")

    # ==================================================
    # 2. Create Initial Leader Drone
    # ==================================================

    leader = Drone(
        drone_id=LEADER_DRONE_ID,
        role="leader"
    )

    base_station.register_drone(leader)

    print(
        f"[SWARM] Initial Leader: "
        f"{leader.drone_id}"
    )

    # ==================================================
    # 3. Create Member Drones
    # ==================================================

    members = []

    for i in range(
        2,
        NUM_MEMBER_DRONES + 2
    ):

        drone = Drone(
            drone_id=f"UAV-{i:02d}",
            role="member"
        )

        base_station.register_drone(
            drone
        )

        members.append(drone)

    print(
        f"[SWARM] Member Drones: "
        f"{len(members)}"
    )

    # ==================================================
    # 4. Configure Leader Election Parameters
    # ==================================================

    election_parameters = {

        "UAV-02": (82, 96, 88, 90),

        "UAV-03": (91, 89, 94, 85),

        "UAV-04": (76, 98, 91, 95),

        "UAV-05": (88, 92, 87, 88),

        "UAV-06": (95, 85, 90, 82),

        "UAV-07": (79, 94, 96, 91),

        "UAV-08": (87, 90, 89, 97),

        "UAV-09": (93, 87, 92, 86),

        "UAV-10": (84, 95, 93, 89)
    }

    for member in members:

        parameters = election_parameters.get(
            member.drone_id
        )

        if parameters is None:
            continue

        (
            member.battery,
            member.trust_score,
            member.signal_quality,
            member.cpu_capability
        ) = parameters

    # ==================================================
    # 5. Initialize Security Protocols
    # ==================================================

    authentication = AuthenticationProtocol(
        base_station
    )

    # STS-secured ECDH key exchange: signs ephemeral keys
    # with the drones' certified long-term private keys, so
    # a MITM cannot silently substitute its own ephemeral
    # keys during session establishment.
    key_exchange = SecureKeyExchangeProtocol()

    secure_communication = SecureCommunication()

    performance = PerformanceEvaluator()

    # ==================================================
    # 6. Initial Mutual Authentication
    #    + ECDH Key Exchange
    #    + Secure Communication
    # ==================================================

    print("\n")
    print("=" * 70)
    print("        INITIAL MUTUAL AUTHENTICATION")
    print("=" * 70)

    successful_auth = 0
    failed_auth = 0
    initial_comm_success = 0
    initial_key_success = 0

    for member in members:

        # --------------------------------------------------
        # Mutual Authentication
        # --------------------------------------------------

        auth_start = time.perf_counter()

        authenticated = (
            authentication.mutual_authentication(
                leader,
                member
            )
        )

        auth_time = (
            time.perf_counter() - auth_start
        ) * 1000

        performance.record(
            "Authentication",
            auth_time,
            "ms",
            "Initial Phase"
        )

        if not authenticated:

            failed_auth += 1
            continue

        successful_auth += 1

        # --------------------------------------------------
        # ECDH Key Exchange
        # --------------------------------------------------

        key_start = time.perf_counter()

        session_established = (
            key_exchange.establish_session(
                leader,
                member
            )
        )

        key_time = (
            time.perf_counter() - key_start
        ) * 1000

        performance.record(
            "ECDH Key Exchange",
            key_time,
            "ms",
            "Initial Phase"
        )

        if not session_established:

            print(
                f"[X] Session establishment failed "
                f"for {member.drone_id}"
            )

            continue

        initial_key_success += 1

        # --------------------------------------------------
        # Secure Communication
        # --------------------------------------------------

        communication_start = (
            time.perf_counter()
        )

        communication_success = (
            secure_communication.send_message(
                leader,
                member,
                f"Mission update for {member.drone_id}"
            )
        )

        communication_time = (
            time.perf_counter()
            - communication_start
        ) * 1000

        performance.record(
            "Secure Communication",
            communication_time,
            "ms",
            "Initial Phase"
        )

        if communication_success:

            initial_comm_success += 1

    # ==================================================
    # 7. Unauthorized Drone Access Test
    # ==================================================

    unauthorized_test = UnauthorizedDroneTest(
        base_station,
        authentication
    )

    unauthorized_result = (
        unauthorized_test.run_test(
            leader
        )
    )

    # ==================================================
    # 8. Replay Attack Test
    # ==================================================

    replay_test = ReplayAttackTest(
        secure_communication
    )

    replay_result = (
        replay_test.run_test(
            leader,
            members[0]
        )
    )

    # ==================================================
    # 8b. Impersonation Attack Test
    # ==================================================

    impersonation_test = ImpersonationAttackTest(
        authentication
    )

    impersonation_result = (
        impersonation_test.run_test(
            leader,
            members[0]
        )
    )

    # ==================================================
    # 8c. Man-in-the-Middle (MITM) Attack Test
    #     Targets the ECDH key-exchange phase itself.
    # ==================================================

    mitm_test = MITMAttackTest(
        key_exchange
    )

    mitm_result = (
        mitm_test.run_test(
            leader,
            members[0]
        )
    )

    # ==================================================
    # 9. Leader Failure and Recovery
    #
    #    SCENARIO 2 first: while the swarm was healthy, a
    #    Deputy Leader was continuously pre-designated
    #    (highest weighted-score Member). If the Deputy is
    #    still online, hand over to it INSTANTLY.
    #
    #    SCENARIO 1 fallback: if there is no usable Deputy,
    #    fall back to the full weighted-score election.
    # ==================================================

    print("\n")
    print("=" * 70)
    print("              LEADER FAILURE & RECOVERY")
    print("=" * 70)

    leader_election = LeaderElection()

    deputy = leader_election.designate_deputy(
        leader,
        members
    )

    if deputy is not None:

        print(
            f"\n[DEPUTY] Standby Deputy Leader "
            f"pre-designated: {deputy.drone_id}"
        )

    election_start = time.perf_counter()

    new_leader, recovery_mode = (
        leader_election.handle_leader_failure(
            leader,
            members,
            deputy
        )
    )

    election_time = (
        time.perf_counter()
        - election_start
    ) * 1000

    performance.record(
        (
            "Leader Recovery (Instant Handoff)"
            if recovery_mode == "INSTANT_HANDOFF"
            else "Leader Recovery (Full Election)"
        ),
        election_time,
        "ms",
        "Recovery Phase"
    )

    # ==================================================
    # 10. Re-authentication with New Leader
    # ==================================================

    new_leader_auth_success = 0
    new_leader_auth_failed = 0
    new_leader_comm_success = 0
    new_leader_key_success = 0

    recovery_start = None

    if new_leader is not None:

        recovery_start = time.perf_counter()

        print("\n")
        print("=" * 70)
        print("       RE-AUTHENTICATION WITH NEW LEADER")
        print("=" * 70)

        print(
            f"\n[RECOVERY] New Leader: "
            f"{new_leader.drone_id}"
        )

        print(
            f"[RECOVERY] Old Leader: "
            f"{leader.drone_id} is OFFLINE"
        )

        # --------------------------------------------------
        # Authenticate Remaining Members
        # --------------------------------------------------

        for member in members:

            # The new leader does not authenticate
            # with itself.
            if member.drone_id == new_leader.drone_id:
                continue

            print("\n" + "-" * 60)

            print(
                f"[RECOVERY] Secure relationship: "
                f"{new_leader.drone_id} <-> "
                f"{member.drone_id}"
            )

            print("-" * 60)

            # --------------------------------------------------
            # Mutual Authentication
            # --------------------------------------------------

            auth_start = time.perf_counter()

            authenticated = (
                authentication.mutual_authentication(
                    new_leader,
                    member
                )
            )

            auth_time = (
                time.perf_counter()
                - auth_start
            ) * 1000

            performance.record(
                "Authentication",
                auth_time,
                "ms",
                "Recovery Phase"
            )

            if not authenticated:

                new_leader_auth_failed += 1

                print(
                    f"[X] Re-authentication failed "
                    f"for {member.drone_id}"
                )

                continue

            new_leader_auth_success += 1

            # --------------------------------------------------
            # New ECDH Session
            # --------------------------------------------------

            key_start = time.perf_counter()

            session_established = (
                key_exchange.establish_session(
                    new_leader,
                    member
                )
            )

            key_time = (
                time.perf_counter()
                - key_start
            ) * 1000

            performance.record(
                "ECDH Key Exchange",
                key_time,
                "ms",
                "Recovery Phase"
            )

            if not session_established:

                print(
                    f"[X] New session establishment failed "
                    f"for {member.drone_id}"
                )

                continue

            new_leader_key_success += 1

            # --------------------------------------------------
            # Secure Communication with New Leader
            # --------------------------------------------------

            communication_start = (
                time.perf_counter()
            )

            communication_success = (
                secure_communication.send_message(
                    new_leader,
                    member,
                    f"New leader mission update for "
                    f"{member.drone_id}"
                )
            )

            communication_time = (
                time.perf_counter()
                - communication_start
            ) * 1000

            performance.record(
                "Secure Communication",
                communication_time,
                "ms",
                "Recovery Phase"
            )

            if communication_success:

                new_leader_comm_success += 1

            else:

                print(
                    f"[X] Communication failed "
                    f"for {member.drone_id}"
                )

        # --------------------------------------------------
        # Recovery Time
        # --------------------------------------------------

        recovery_time = (
            time.perf_counter()
            - recovery_start
        ) * 1000

        performance.record(
            "Total Recovery",
            recovery_time,
            "ms",
            "Recovery Phase"
        )

        # --------------------------------------------------
        # Swarm Recovery Summary
        # --------------------------------------------------

        print("\n")
        print("=" * 70)
        print("              SWARM RECOVERY SUMMARY")
        print("=" * 70)

        print(
            f"New Leader             : "
            f"{new_leader.drone_id}"
        )

        print(
            f"Re-authentication      : "
            f"{new_leader_auth_success}/8"
        )

        print(
            f"Authentication Failed  : "
            f"{new_leader_auth_failed}/8"
        )

        print(
            f"New ECDH Sessions      : "
            f"{new_leader_key_success}/8"
        )

        print(
            f"Secure Communication   : "
            f"{new_leader_comm_success}/8"
        )

        recovery_success = (
            new_leader_auth_success == 8
            and new_leader_key_success == 8
            and new_leader_comm_success == 8
        )

        if recovery_success:

            print(
                "[+] Swarm successfully recovered "
                "after leader failure."
            )

        else:

            print(
                "[X] Swarm recovery was incomplete."
            )

    else:

        recovery_success = False

        print(
            "\n[X] Leader re-election failed."
        )

    # ==================================================
    # 11. New Leader Status
    # ==================================================

    print("\n")
    print("=" * 70)
    print("              NEW LEADER STATUS")
    print("=" * 70)

    if new_leader is not None:

        print(
            f"Previous Leader : "
            f"{leader.drone_id}"
        )

        print(
            f"New Leader      : "
            f"{new_leader.drone_id}"
        )

        print(
            f"New Leader Role : "
            f"{new_leader.role}"
        )

        print(
            f"New Leader      : "
            f"{'ONLINE' if new_leader.online else 'OFFLINE'}"
        )

        print(
            f"New Leader Auth : "
            f"{'AUTHORIZED' if new_leader.authorized else 'NOT AUTHORIZED'}"
        )

    else:

        print(
            "New Leader      : NONE"
        )

    # ==================================================
    # 12. Final Simulation Summary
    # ==================================================

    print("\n")
    print("=" * 70)
    print("                    SIMULATION SUMMARY")
    print("=" * 70)

    print(
        f"Base Station          : "
        f"{base_station.station_id}"
    )

    print(
        f"Initial Leader        : "
        f"{leader.drone_id}"
    )

    print(
        f"Final Leader          : "
        f"{new_leader.drone_id if new_leader else 'NONE'}"
    )

    print(
        f"Member Drones         : "
        f"{len(members)}"
    )

    print(
        f"Initial Auth          : "
        f"{successful_auth}/{len(members)}"
    )

    print(
        f"Initial ECDH          : "
        f"{initial_key_success}/{len(members)}"
    )

    print(
        f"Initial Communication : "
        f"{initial_comm_success}/{len(members)}"
    )

    print(
        f"Unauthorized Test     : "
        f"{'PASSED' if unauthorized_result else 'FAILED'}"
    )

    print(
        f"Replay Attack Test    : "
        f"{'PASSED' if replay_result else 'FAILED'}"
    )

    print(
        f"Impersonation Test    : "
        f"{'PASSED' if impersonation_result else 'FAILED'}"
    )

    print(
        f"MITM Attack Test      : "
        f"{'PASSED' if mitm_result else 'FAILED'}"
    )

    print(
        f"Leader Recovery Mode  : "
        f"{recovery_mode}"
    )

    print(
        f"Leader Election       : "
        f"{'PASSED' if new_leader else 'FAILED'}"
    )

    print(
        f"Leader Recovery       : "
        f"{'PASSED' if recovery_success else 'FAILED'}"
    )

    # ==================================================
    # 13. Final Member Status
    # ==================================================

    print("\nMember Status:")

    for member in members:

        # --------------------------------------------------
        # New Leader
        # --------------------------------------------------

        if (
            new_leader is not None
            and member.drone_id == new_leader.drone_id
        ):

            print(
                f"{member.drone_id:<8} -> "
                f"LEADER   | "
                f"AUTHORIZED      | "
                f"LEADER NODE      | "
                f"{'ONLINE' if member.online else 'OFFLINE'}"
            )

            continue

        # --------------------------------------------------
        # Authentication Status
        # --------------------------------------------------

        auth_status = (
            "AUTHENTICATED"
            if member.authorized
            else "REJECTED"
        )

        # --------------------------------------------------
        # Session Key with Final Leader
        # --------------------------------------------------

        if new_leader is not None:

            session_ready = (
                member.get_session_key(
                    new_leader.drone_id
                ) is not None
            )

        else:

            session_ready = False

        session_status = (
            "FINAL KEY READY"
            if session_ready
            else "NO FINAL KEY"
        )

        # --------------------------------------------------
        # Online Status
        # --------------------------------------------------

        online_status = (
            "ONLINE"
            if member.online
            else "OFFLINE"
        )

        print(
            f"{member.drone_id:<8} -> "
            f"MEMBER   | "
            f"{auth_status:<15} | "
            f"{session_status:<16} | "
            f"{online_status}"
        )

    # ==================================================
    # 14. Final Swarm State
    # ==================================================

    print("\n")
    print("=" * 70)
    print("                     FINAL SWARM STATE")
    print("=" * 70)

    if new_leader is not None and recovery_success:

        print(
            f"[+] Current Leader: "
            f"{new_leader.drone_id}"
        )

        print(
            f"[+] Previous Leader: "
            f"{leader.drone_id} (OFFLINE)"
        )

        print(
            f"[+] Active Member Drones: "
            f"{len(members) - 1}"
        )

        print(
            "[+] Authentication restored."
        )

        print(
            "[+] New ECDH sessions established."
        )

        print(
            "[+] Secure communication restored."
        )

        print(
            "[+] Swarm successfully recovered."
        )

    else:

        print(
            "[X] Swarm recovery failed or was incomplete."
        )

    # ==================================================
    # 15. Performance Evaluation
    # ==================================================

    performance.display_results()

    performance.display_statistics()

    performance.export_csv(
        "performance_results.csv"
    )

    print("\n")
    print("=" * 70)
    print("                 SIMULATION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()