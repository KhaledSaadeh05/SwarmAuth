import csv
import statistics

from traffic_test import TrafficEvaluator


# ==================================================
# Configuration
# ==================================================

RUNS = 10

OUTPUT_FILE = "evaluation_results.csv"


# ==================================================
# Helper Functions
# ==================================================

def calculate_average(values):

    return statistics.mean(values)


def calculate_minimum(values):

    return min(values)


def calculate_maximum(values):

    return max(values)


def calculate_std_dev(values):

    if len(values) < 2:
        return 0.0

    return statistics.stdev(values)


# ==================================================
# Main Evaluation
# ==================================================

def run_evaluation():

    results = []

    print("=" * 70)
    print("              SWARMAUTH PERFORMANCE EVALUATION")
    print("=" * 70)

    print(
        f"\nRunning {RUNS} independent evaluations...\n"
    )

    # ==================================================
    # Run Independent Evaluations
    # ==================================================

    for run_number in range(1, RUNS + 1):

        print(
            f"[RUN {run_number}/{RUNS}] "
            f"Running traffic evaluation..."
        )

        try:

            evaluator = TrafficEvaluator()

            evaluator.run()

            metrics = (
                evaluator.metrics.get_results()
            )

            # --------------------------------------------------
            # Store Results
            # --------------------------------------------------

            results.append({

                "Run":
                    run_number,

                "Authentication Success Rate":
                    metrics[
                        "Authentication Success Rate"
                    ],

                "Authentication Latency":
                    metrics[
                        "Average Authentication Latency"
                    ],

                "Packet Delivery Ratio":
                    metrics[
                        "Packet Delivery Ratio"
                    ],

                "Attack Detection Rate":
                    metrics[
                        "Attack Detection Rate"
                    ],

                "Authentication Communication Overhead":
                    metrics[
                        "Authentication Communication Overhead"
                    ],

                "Communication Overhead Percentage":
                    metrics[
                        "Communication Overhead Percentage"
                    ],

                "Baseline Communication Bytes":
                    metrics[
                        "Baseline Communication Bytes"
                    ],

                "Secure Communication Bytes":
                    metrics[
                        "Secure Communication Bytes"
                    ]
            })

            # --------------------------------------------------
            # Display Run Result
            # --------------------------------------------------

            print(
                f"[OK] "
                f"Auth="
                f"{metrics['Authentication Success Rate']:.2f}% | "
                f"Latency="
                f"{metrics['Average Authentication Latency']:.4f} ms | "
                f"PDR="
                f"{metrics['Packet Delivery Ratio']:.2f}% | "
                f"Detection="
                f"{metrics['Attack Detection Rate']:.2f}% | "
                f"Auth Overhead="
                f"{metrics['Authentication Communication Overhead']} bytes"
            )

        except Exception as error:

            print(
                f"[ERROR] Run {run_number} failed."
            )

            print(
                f"Reason: {error}"
            )

    # ==================================================
    # Check Successful Runs
    # ==================================================

    if not results:

        print("\nNo successful evaluation runs.")

        return

    # ==================================================
    # Extract Metrics
    # ==================================================

    authentication_success_values = [

        row[
            "Authentication Success Rate"
        ]

        for row in results
    ]

    authentication_latency_values = [

        row[
            "Authentication Latency"
        ]

        for row in results
    ]

    packet_delivery_values = [

        row[
            "Packet Delivery Ratio"
        ]

        for row in results
    ]

    attack_detection_values = [

        row[
            "Attack Detection Rate"
        ]

        for row in results
    ]

    authentication_overhead_values = [

        row[
            "Authentication Communication Overhead"
        ]

        for row in results
    ]

    overhead_percentage_values = [

        row[
            "Communication Overhead Percentage"
        ]

        for row in results
    ]

    baseline_bytes_values = [

        row[
            "Baseline Communication Bytes"
        ]

        for row in results
    ]

    secure_bytes_values = [

        row[
            "Secure Communication Bytes"
        ]

        for row in results
    ]

    # ==================================================
    # Calculate Final Statistics
    # ==================================================

    average_authentication_success = (
        calculate_average(
            authentication_success_values
        )
    )

    average_authentication_latency = (
        calculate_average(
            authentication_latency_values
        )
    )

    average_packet_delivery = (
        calculate_average(
            packet_delivery_values
        )
    )

    average_attack_detection = (
        calculate_average(
            attack_detection_values
        )
    )

    average_authentication_overhead = (
        calculate_average(
            authentication_overhead_values
        )
    )

    average_overhead_percentage = (
        calculate_average(
            overhead_percentage_values
        )
    )

    average_baseline_bytes = (
        calculate_average(
            baseline_bytes_values
        )
    )

    average_secure_bytes = (
        calculate_average(
            secure_bytes_values
        )
    )

    # ==================================================
    # Evaluation Summary
    # ==================================================

    print("\n")

    print("=" * 70)
    print("                 EVALUATION SUMMARY")
    print("=" * 70)

    print(
        f"Successful Runs                 : "
        f"{len(results)}/{RUNS}"
    )

    print()

    print(
        f"Authentication Success Rate     : "
        f"{average_authentication_success:.2f}%"
    )

    print(
        f"Authentication Latency          : "
        f"{average_authentication_latency:.4f} ms"
    )

    print(
        f"Packet Delivery Ratio           : "
        f"{average_packet_delivery:.2f}%"
    )

    print(
        f"Attack Detection Rate           : "
        f"{average_attack_detection:.2f}%"
    )

    print(
        f"Authentication Communication    : "
        f"{average_authentication_overhead:.2f} bytes"
    )

    print(
        f"Overhead Percentage              : "
        f"{average_overhead_percentage:.2f}%"
    )

    print(
        f"Baseline Communication          : "
        f"{average_baseline_bytes:.2f} bytes"
    )

    print(
        f"Secure Communication            : "
        f"{average_secure_bytes:.2f} bytes"
    )

    # ==================================================
    # Latency Statistics
    # ==================================================

    print("\n")

    print("-" * 70)
    print("                AUTHENTICATION LATENCY")
    print("-" * 70)

    print(
        f"Average : "
        f"{calculate_average(authentication_latency_values):.4f} ms"
    )

    print(
        f"Minimum : "
        f"{calculate_minimum(authentication_latency_values):.4f} ms"
    )

    print(
        f"Maximum : "
        f"{calculate_maximum(authentication_latency_values):.4f} ms"
    )

    print(
        f"Std Dev : "
        f"{calculate_std_dev(authentication_latency_values):.4f} ms"
    )

    # ==================================================
    # Authentication Overhead Statistics
    # ==================================================

    print("\n")

    print("-" * 70)
    print("          AUTHENTICATION COMMUNICATION OVERHEAD")
    print("-" * 70)

    print(
        f"Average : "
        f"{calculate_average(authentication_overhead_values):.2f} bytes"
    )

    print(
        f"Minimum : "
        f"{calculate_minimum(authentication_overhead_values):.2f} bytes"
    )

    print(
        f"Maximum : "
        f"{calculate_maximum(authentication_overhead_values):.2f} bytes"
    )

    print(
        f"Std Dev : "
        f"{calculate_std_dev(authentication_overhead_values):.2f} bytes"
    )

    # ==================================================
    # Security Stability
    # ==================================================

    print("\n")

    print("-" * 70)
    print("                  SECURITY STABILITY")
    print("-" * 70)

    if (
        average_authentication_success == 100.0
        and average_packet_delivery == 100.0
        and average_attack_detection == 100.0
    ):

        print(
            "[+] All core security metrics remained "
            "at 100% across the successful runs."
        )

    else:

        print(
            "[!] Some metrics varied across the runs."
        )

    # ==================================================
    # Export CSV
    # ==================================================

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        fieldnames = [

            "Run",

            "Authentication Success Rate",

            "Authentication Latency",

            "Packet Delivery Ratio",

            "Attack Detection Rate",

            "Authentication Communication Overhead",

            "Communication Overhead Percentage",

            "Baseline Communication Bytes",

            "Secure Communication Bytes"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        writer.writerows(
            results
        )

    # ==================================================
    # Final Message
    # ==================================================

    print("\n")

    print(
        f"[RESULTS] Saved to: "
        f"{OUTPUT_FILE}"
    )

    print("=" * 70)


# ==================================================
# Program Entry Point
# ==================================================

if __name__ == "__main__":

    run_evaluation()