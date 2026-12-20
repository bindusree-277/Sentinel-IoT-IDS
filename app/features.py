import numpy as np

FEATURES_46 = [
    "flow_duration", "Header_Length", "Protocol Type", "Duration",
    "Rate", "Srate", "Drate", "fin_flag_number", "syn_flag_number",
    "rst_flag_number", "psh_flag_number", "ack_flag_number",
    "ece_flag_number", "cwr_flag_number", "ack_count",
    "syn_count", "fin_count", "urg_count", "rst_count",
    "psh_count", "ece_count", "cwr_count", "Tot sum", "Min",
    "Max", "AVG", "Std", "Tot size", "IAT", "Number",
    "Magnitue", "Radius", "Covariance", "Variance", "Weight",
    "TCP", "UDP", "ICMP", "IPv", "LLC", "Tot size_2",
    "Variance_2", "Std_2", "Radius_2", "Weight_2", "Magnitue_2",
]

CLASSES_34 = [
    "BenignTraffic", "DDoS-SynonymousIP_Flood", "DoS-SYN_Flood", "Recon-PortScan",
    "Mirai-greeth_flood", "Mirai-udpplain", "Recon-OSScan", "DoS-TCP_Flood",
    "DDoS-TCP_Flood", "DDoS-UDP_Flood", "VulnerabilityScan", "DNS_Spoofing",
    "MITM-ArpSpoofing", "DDoS-ICMP_Flood", "DoS-UDP_Flood", "Mirai-greip_flood",
    "DDoS-PSHACK_Flood", "DoS-HTTP_Flood", "DDoS-RSTFINFlood", "DictionaryBruteForce",
    "Recon-HostDiscovery", "CommandInjection", "SqlInjection", "XSS",
    "Backdoor_Malware", "BrowserHijacking", "Uploading_Attack", "Recon-PingSweep",
    "DDoS-ACK_Fragmentation", "DDoS-UDP_Fragmentation", "DoS-UDP_Fragmentation",
    "DDoS-SlowLoris", "DDoS-ICMP_Fragmentation", "DoS-SlowLoris",
]


def extract_flow_features(packet_sizes, packet_times, protocol_type=17.0):
    iats = np.diff(packet_times) if len(packet_times) > 1 else np.array([0.001])
    flow_duration = float(np.sum(iats)) + 1e-5
    tot_packets = float(len(packet_sizes))
    tot_sum = float(np.sum(packet_sizes))
    min_size = float(np.min(packet_sizes))
    max_size = float(np.max(packet_sizes))
    avg_size = float(np.mean(packet_sizes))
    std_size = float(np.std(packet_sizes))
    var_size = float(np.var(packet_sizes))
    magnitude = float(np.sqrt(np.mean(np.square(packet_sizes))))
    radius = float(std_size / 2.0)
    pps = round(tot_packets / flow_duration, 1)

    values = [
        flow_duration, 54.0, protocol_type, flow_duration,
        pps, pps, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0,
        0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, tot_sum, min_size,
        max_size, avg_size, std_size, tot_packets, float(np.mean(iats)), tot_packets,
        magnitude, radius, var_size / 2.0, var_size, tot_packets * 1.5,
        1.0 if protocol_type == 6.0 else 0.0,
        1.0 if protocol_type == 17.0 else 0.0,
        0.0, 1.0, 0.0, tot_packets,
        var_size, std_size, radius, tot_packets * 1.5, magnitude,
    ]
    return values, pps
