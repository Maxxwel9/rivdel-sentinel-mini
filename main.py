import csv
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORT_DIR = BASE_DIR / "reports"

SUSPICIOUS_PORTS = {22, 23, 3389, 445}
BLOCK_THRESHOLD = 7


def load_events(filename, source):
    """Load events from a JSON data source."""
    path = DATA_DIR / filename

    with path.open(encoding="utf-8") as file:
        events = json.load(file)

    for event in events:
        event["source"] = source

    return events


def analyze_events(events):
    """Calculate a simple risk score for every source IP."""
    grouped = defaultdict(list)

    for event in events:
        ip = event.get("src_ip")
        if ip:
            grouped[ip].append(event)

    results = []

    for ip, ip_events in grouped.items():
        ports = {
            event.get("dest_port")
            for event in ip_events
            if event.get("dest_port") is not None
        }

        suspicious_ports = ports & SUSPICIOUS_PORTS

        score = 0
        score += len(suspicious_ports) * 2

        if len(ip_events) >= 2:
            score += 2

        if len(ports) >= 2:
            score += 3

        score = min(score, 10)

        if score >= 7:
            level = "High"
            action = "SIMULATED BLOCK"
        elif score >= 4:
            level = "Medium"
            action = "REVIEW"
        else:
            level = "Low"
            action = "ALLOW"

        results.append({
            "src_ip": ip,
            "events_count": len(ip_events),
            "ports": sorted(ports),
            "suspicious_ports": sorted(suspicious_ports),
            "risk_score": score,
            "risk_level": level,
            "action": action,
            "sources": sorted({
                event["source"] for event in ip_events
            }),
        })

    return sorted(
        results,
        key=lambda item: item["risk_score"],
        reverse=True,
    )


def save_reports(results, total_events):
    """Save analysis results in JSON, CSV and PNG formats."""
    REPORT_DIR.mkdir(exist_ok=True)

    report = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "total_events": total_events,
        "analyzed_ips": len(results),
        "results": results,
    }

    json_path = REPORT_DIR / "report.json"
    with json_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    csv_path = REPORT_DIR / "report.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as file:
        fields = [
            "src_ip",
            "events_count",
            "ports",
            "suspicious_ports",
            "risk_score",
            "risk_level",
            "action",
            "sources",
        ]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for result in results:
            row = result.copy()
            row["ports"] = ", ".join(map(str, row["ports"]))
            row["suspicious_ports"] = ", ".join(
                map(str, row["suspicious_ports"])
            )
            row["sources"] = ", ".join(row["sources"])
            writer.writerow(row)

    levels = ["Low", "Medium", "High"]
    counts = [
        sum(result["risk_level"] == level for result in results)
        for level in levels
    ]

    plt.figure(figsize=(7, 4))
    bars = plt.bar(levels, counts)
    plt.title("Detected IP addresses by risk level")
    plt.xlabel("Risk level")
    plt.ylabel("Number of IP addresses")
    plt.grid(axis="y", alpha=0.3)

    for bar, count in zip(bars, counts):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            str(count),
            ha="center",
            va="bottom",
        )

    plt.tight_layout()
    plt.savefig(REPORT_DIR / "risk_chart.png", dpi=150)
    plt.close()


def main():
    print("=" * 50)
    print("RivDel Sentinel Mini")
    print("Simple network threat analysis")
    print("=" * 50)

    suricata_events = load_events("suricata.json", "Suricata")
    zeek_events = load_events("zeek.json", "Zeek")
    events = suricata_events + zeek_events

    print(f"\nLoaded Suricata events: {len(suricata_events)}")
    print(f"Loaded Zeek events:     {len(zeek_events)}")
    print(f"Total events:           {len(events)}")

    results = analyze_events(events)

    print("\nAnalysis results:")
    for result in results:
        print(
            f"[{result['risk_level']:6}] {result['src_ip']:15} "
            f"score={result['risk_score']:2}/10 "
            f"action={result['action']}"
        )

        if result["action"] == "SIMULATED BLOCK":
            print(
                f"  -> Simulated response: "
                f"IP {result['src_ip']} would be blocked."
            )

    save_reports(results, len(events))

    print("\nReports saved:")
    print("  reports/report.json")
    print("  reports/report.csv")
    print("  reports/risk_chart.png")
    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()
