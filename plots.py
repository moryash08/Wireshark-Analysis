import os
import pyshark
import matplotlib.pyplot as plt
from collections import Counter
import numpy as np

TRACE_FILE = "trace_wifi.pcapng"

def estimate_hops(ttl):
    """
    Rough hop-count estimator based on common initial TTL values.
    Typical initial TTLs: 64 (Linux), 128 (Windows), 255 (some routers).
    We choose the smallest standard value >= observed TTL.
    """
    if ttl is None:
        return None
    try:
        ttl = int(ttl)
    except ValueError:
        return None

    if ttl <= 0:
        return None

    if ttl <= 64:
        init = 64
    elif ttl <= 128:
        init = 128
    else:
        init = 255

    return init - ttl


def load_trace():
    """
    Single pass over the pcap to extract all data needed for plots.
    """
    cap = pyshark.FileCapture(TRACE_FILE, only_summaries=False)

    packet_lengths = []
    timestamps = []
    protocol_counter = Counter()
    protocol_bytes = Counter()
    ttl_values = []
    hop_counts = []

    # simple classification by size
    size_classes = Counter()  # keys: 'small', 'medium', 'large'

    for pkt in cap:
        try:
            length = int(pkt.length)
            ts = float(pkt.sniff_timestamp)
            packet_lengths.append(length)
            timestamps.append(ts)

            # protocol classification
            layers = [layer._layer_name for layer in pkt.layers]
            if "http" in layers:
                proto = "HTTP"
            elif "tcp" in layers:
                proto = "TCP"
            elif "udp" in layers:
                proto = "UDP"
            elif "icmp" in layers:
                proto = "ICMP"
            elif "arp" in layers:
                proto = "ARP"
            elif "ip" in layers or "ipv6" in layers:
                proto = "IP/IPv6"
            else:
                proto = "OTHER"

            protocol_counter[proto] += 1
            protocol_bytes[proto] += length

            # size class
            if length <= 100:
                size_classes["small"] += 1
            elif length >= 1000:
                size_classes["large"] += 1
            else:
                size_classes["medium"] += 1

            # TTL / Hop count
            ip_layer = None
            if hasattr(pkt, "ip"):
                ip_layer = pkt.ip
            elif hasattr(pkt, "ipv6"):
                ip_layer = pkt.ipv6

            if ip_layer is not None:
                ttl = None
                if hasattr(ip_layer, "ttl"):
                    ttl = ip_layer.ttl
                elif hasattr(ip_layer, "hlim"):
                    ttl = ip_layer.hlim

                if ttl is not None:
                    ttl_int = int(ttl)
                    ttl_values.append(ttl_int)
                    hops = estimate_hops(ttl_int)
                    if hops is not None and hops >= 0:
                        hop_counts.append(hops)

        except Exception:
            continue

    cap.close()

    return {
        "packet_lengths": packet_lengths,
        "timestamps": timestamps,
        "protocol_counter": protocol_counter,
        "protocol_bytes": protocol_bytes,
        "ttl_values": ttl_values,
        "hop_counts": hop_counts,
        "size_classes": size_classes,
    }


def plot_protocol_distribution_packets(protocol_counter):
    labels = list(protocol_counter.keys())
    counts = list(protocol_counter.values())

    plt.figure(figsize=(8, 6))
    plt.bar(labels, counts)
    plt.title("Protocol Distribution (by Packet Count)")
    plt.xlabel("Protocol")
    plt.ylabel("Number of Packets")
    plt.tight_layout()
    plt.savefig("plots/protocol_distribution.png")
    plt.close()


def plot_protocol_distribution_bytes(protocol_bytes):
    labels = list(protocol_bytes.keys())
    counts = list(protocol_bytes.values())

    plt.figure(figsize=(8, 6))
    plt.bar(labels, counts)
    plt.title("Protocol Distribution (by Bytes)")
    plt.xlabel("Protocol")
    plt.ylabel("Total Bytes")
    plt.tight_layout()
    plt.savefig("plots/protocol_distribution_bytes.png")
    plt.close()


def plot_packet_size_histogram(packet_lengths):
    plt.figure(figsize=(10, 6))
    plt.hist(packet_lengths, bins=50)
    plt.title("Packet Size Histogram")
    plt.xlabel("Packet Length (bytes)")
    plt.ylabel("Frequency")
    plt.tight_layout()
    plt.savefig("plots/packet_size_histogram.png")
    plt.close()


def plot_packet_size_cdf(packet_lengths):
    arr = np.array(packet_lengths)
    arr_sorted = np.sort(arr)
    n = len(arr_sorted)
    y = np.arange(1, n + 1) / n

    plt.figure(figsize=(10, 6))
    plt.plot(arr_sorted, y)
    plt.title("Packet Size CDF")
    plt.xlabel("Packet Length (bytes)")
    plt.ylabel("Cumulative Probability")
    plt.tight_layout()
    plt.savefig("plots/packet_size_cdf.png")
    plt.close()


def plot_throughput_over_time(packet_lengths, timestamps, window=1.0):
    times = np.array(timestamps)
    sizes = np.array(packet_lengths)

    if len(times) == 0:
        return

    start = times.min()
    end = times.max()
    bins = np.arange(start, end + window, window)

    throughput = []
    for i in range(len(bins) - 1):
        mask = (times >= bins[i]) & (times < bins[i + 1])
        bits = sizes[mask].sum() * 8
        throughput.append(bits)

    plt.figure(figsize=(12, 6))
    plt.plot(bins[:-1] - start, throughput)
    plt.title("Throughput Over Time")
    plt.xlabel("Time since start (s)")
    plt.ylabel("Bits per second in {}s windows".format(window))
    plt.tight_layout()
    plt.savefig("plots/throughput.png")
    plt.close()


def plot_size_class_distribution(size_classes):
    labels = ["small (<=100B)", "medium (100-1000B)", "large (>=1000B)"]
    counts = [
        size_classes.get("small", 0),
        size_classes.get("medium", 0),
        size_classes.get("large", 0),
    ]

    plt.figure(figsize=(7, 7))
    plt.bar(labels, counts)
    plt.title("Packet Size Class Distribution")
    plt.xlabel("Class")
    plt.ylabel("Number of Packets")
    plt.xticks(rotation=20)
    plt.tight_layout()
    plt.savefig("plots/size_class_distribution.png")
    plt.close()


def plot_ttl_distribution(ttl_values):
    if not ttl_values:
        return

    plt.figure(figsize=(10, 6))
    plt.hist(ttl_values, bins=range(0, 256, 4))
    plt.title("TTL Distribution")
    plt.xlabel("TTL / Hop Limit")
    plt.ylabel("Number of Packets")
    plt.tight_layout()
    plt.savefig("plots/ttl_distribution.png")
    plt.close()


def plot_hopcount_distribution(hop_counts):
    if not hop_counts:
        return

    plt.figure(figsize=(10, 6))
    plt.hist(hop_counts, bins=range(0, max(hop_counts) + 2))
    plt.title("Estimated Hop Count Distribution")
    plt.xlabel("Estimated Hop Count")
    plt.ylabel("Number of Packets")
    plt.tight_layout()
    plt.savefig("plots/hopcount_distribution.png")
    plt.close()


def plot_interarrival_histogram(timestamps):
    if len(timestamps) < 2:
        return
    ts_arr = np.array(sorted(timestamps))
    diffs = np.diff(ts_arr)  # in seconds

    # cap extremely large gaps just for nicer plotting if needed
    # but here we just choose log-ish spaced bins:
    bins = np.concatenate((
        np.linspace(0, 0.01, 20),
        np.linspace(0.01, 0.1, 10),
        np.linspace(0.1, 1.0, 10),
    ))

    plt.figure(figsize=(10, 6))
    plt.hist(diffs, bins=bins)
    plt.title("Inter-arrival Time Histogram")
    plt.xlabel("Inter-arrival time (s)")
    plt.ylabel("Frequency")
    plt.tight_layout()
    plt.savefig("plots/interarrival_histogram.png")
    plt.close()


def main():
    # Ensure output directory exists before saving figures
    os.makedirs("plots", exist_ok=True)

    data = load_trace()

    packet_lengths = data["packet_lengths"]
    timestamps = data["timestamps"]
    protocol_counter = data["protocol_counter"]
    protocol_bytes = data["protocol_bytes"]
    ttl_values = data["ttl_values"]
    hop_counts = data["hop_counts"]
    size_classes = data["size_classes"]

    # Plots
    if protocol_counter:
        plot_protocol_distribution_packets(protocol_counter)
        plot_protocol_distribution_bytes(protocol_bytes)

    if packet_lengths:
        plot_packet_size_histogram(packet_lengths)
        plot_packet_size_cdf(packet_lengths)

    if timestamps and packet_lengths:
        plot_throughput_over_time(packet_lengths, timestamps)

    if size_classes:
        plot_size_class_distribution(size_classes)

    if ttl_values:
        plot_ttl_distribution(ttl_values)

    if hop_counts:
        plot_hopcount_distribution(hop_counts)

    if timestamps:
        plot_interarrival_histogram(timestamps)


if __name__ == "__main__":
    main()
