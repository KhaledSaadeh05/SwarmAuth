import csv
import os
import matplotlib.pyplot as plt


INPUT_FILE = "evaluation_results.csv"
OUTPUT_DIR = "graphs"


def load_results():

    results = []

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            results.append({
                "Run":
                    int(row["Run"]),

                "Authentication Success Rate":
                    float(
                        row[
                            "Authentication Success Rate"
                        ]
                    ),

                "Authentication Latency":
                    float(
                        row[
                            "Authentication Latency"
                        ]
                    ),

                "Packet Delivery Ratio":
                    float(
                        row[
                            "Packet Delivery Ratio"
                        ]
                    ),

                "Attack Detection Rate":
                    float(
                        row[
                            "Attack Detection Rate"
                        ]
                    ),

                "Authentication Communication Overhead":
                    float(
                        row[
                            "Authentication Communication Overhead"
                        ]
                    ),

                "Baseline Communication Bytes":
                    float(
                        row[
                            "Baseline Communication Bytes"
                        ]
                    ),

                "Secure Communication Bytes":
                    float(
                        row[
                            "Secure Communication Bytes"
                        ]
                    )
            })

    return results


def create_output_directory():

    if not os.path.exists(OUTPUT_DIR):

        os.makedirs(OUTPUT_DIR)


def graph_authentication_latency(results):

    runs = [
        row["Run"]
        for row in results
    ]

    latency = [
        row["Authentication Latency"]
        for row in results
    ]

    plt.figure(figsize=(9, 5))

    plt.plot(
        runs,
        latency,
        marker="o"
    )

    plt.title(
        "Authentication Latency Across Evaluation Runs"
    )

    plt.xlabel(
        "Evaluation Run"
    )

    plt.ylabel(
        "Authentication Latency (ms)"
    )

    plt.xticks(runs)

    plt.grid(
        True,
        alpha=0.3
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(
            OUTPUT_DIR,
            "authentication_latency.png"
        ),
        dpi=300
    )

    plt.close()


def graph_authentication_overhead(results):

    runs = [
        row["Run"]
        for row in results
    ]

    overhead = [
        row[
            "Authentication Communication Overhead"
        ]
        for row in results
    ]

    plt.figure(figsize=(9, 5))

    plt.plot(
        runs,
        overhead,
        marker="o"
    )

    plt.title(
        "Authentication Communication Overhead"
    )

    plt.xlabel(
        "Evaluation Run"
    )

    plt.ylabel(
        "Authentication Overhead (bytes)"
    )

    plt.xticks(runs)

    plt.grid(
        True,
        alpha=0.3
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(
            OUTPUT_DIR,
            "authentication_overhead.png"
        ),
        dpi=300
    )

    plt.close()


def graph_security_metrics(results):

    runs = [
        row["Run"]
        for row in results
    ]

    authentication = [
        row[
            "Authentication Success Rate"
        ]
        for row in results
    ]

    pdr = [
        row[
            "Packet Delivery Ratio"
        ]
        for row in results
    ]

    detection = [
        row[
            "Attack Detection Rate"
        ]
        for row in results
    ]

    plt.figure(figsize=(9, 5))

    plt.plot(
        runs,
        authentication,
        marker="o",
        label="Authentication Success Rate"
    )

    plt.plot(
        runs,
        pdr,
        marker="s",
        label="Packet Delivery Ratio"
    )

    plt.plot(
        runs,
        detection,
        marker="^",
        label="Attack Detection Rate"
    )

    plt.title(
        "SwarmAuth Security Metrics"
    )

    plt.xlabel(
        "Evaluation Run"
    )

    plt.ylabel(
        "Rate (%)"
    )

    plt.ylim(
        0,
        105
    )

    plt.xticks(runs)

    plt.grid(
        True,
        alpha=0.3
    )

    plt.legend()

    plt.tight_layout()

    plt.savefig(
        os.path.join(
            OUTPUT_DIR,
            "security_metrics.png"
        ),
        dpi=300
    )

    plt.close()


def graph_before_after(results):

    baseline = sum(
        row[
            "Baseline Communication Bytes"
        ]
        for row in results
    ) / len(results)

    secure = sum(
        row[
            "Secure Communication Bytes"
        ]
        for row in results
    ) / len(results)

    labels = [
        "Without Authentication",
        "With SwarmAuth"
    ]

    values = [
        baseline,
        secure
    ]

    plt.figure(figsize=(8, 5))

    plt.bar(
        labels,
        values
    )

    plt.title(
        "Application Communication Size Before and After SwarmAuth"
    )

    plt.ylabel(
        "Communication Bytes"
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(
            OUTPUT_DIR,
            "before_after_communication.png"
        ),
        dpi=300
    )

    plt.close()


def main():

    print("=" * 70)
    print("              SWARMAUTH GRAPH GENERATOR")
    print("=" * 70)

    if not os.path.exists(INPUT_FILE):

        print(
            f"\n[ERROR] {INPUT_FILE} was not found."
        )

        print(
            "Run evaluation.py first."
        )

        return

    results = load_results()

    if not results:

        print(
            "\n[ERROR] No evaluation results found."
        )

        return

    create_output_directory()

    print(
        f"\n[INFO] Loaded {len(results)} evaluation runs."
    )

    graph_authentication_latency(results)

    print(
        "[OK] Authentication latency graph created."
    )

    graph_authentication_overhead(results)

    print(
        "[OK] Authentication overhead graph created."
    )

    graph_security_metrics(results)

    print(
        "[OK] Security metrics graph created."
    )

    graph_before_after(results)

    print(
        "[OK] Before/after communication graph created."
    )

    print("\n")

    print("=" * 70)
    print("                 GRAPH GENERATION COMPLETE")
    print("=" * 70)

    print(
        f"\nGraphs saved in: {OUTPUT_DIR}/"
    )


if __name__ == "__main__":

    main()