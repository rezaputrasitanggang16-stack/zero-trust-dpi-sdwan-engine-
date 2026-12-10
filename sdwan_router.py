import heapq
import random


def compute_sla_cost(latency_ms: float, jitter_ms: float, loss_pct: float, app_profile: str) -> float:
    """Menghitung Composite Link Cost berdasarkan profil sensitivitas SLA aplikasi."""
    if app_profile == "REALTIME_VOICE_VIDEO":  # HP Poly & Huawei IdeaHub S2
        return round((latency_ms * 1.0) + (jitter_ms * 4.5) + ((loss_pct ** 2) * 50.0), 2)
    elif app_profile == "CRITICAL_SECURITY_VPN":  # FortiGate IPsec / Meraki Cloud
        return round((latency_ms * 1.5) + (jitter_ms * 2.0) + ((loss_pct ** 2) * 40.0), 2)
    else:  # BULK_BACKUP_TRAFFIC
        return round((latency_ms * 0.8) + (jitter_ms * 0.5) + ((loss_pct ** 2) * 15.0), 2)


def dijkstra_best_path(graph: dict, start: str, goal: str):
    """Algoritma Dijkstra untuk mencari jalur SD-WAN dengan biaya SLA terendah."""
    queue = [(0.0, start, [start])]
    visited = set()

    while queue:
        cost, node, path = heapq.heappop(queue)
        if node == goal:
            return round(cost, 2), path
        if node in visited:
            continue
        visited.add(node)
        for neighbor, weight in graph.get(node, {}).items():
            if neighbor not in visited:
                heapq.heappush(queue, (cost + weight, neighbor, path + [neighbor]))
    return float("inf"), []


def evaluate_sdwan_steering(degrade_indosat: bool = False) -> dict:
    """Mengevaluasi telemetri WAN1 Indosat vs WAN2 Remala dan menentukan jalur optimal per kelas trafik."""
    if degrade_indosat:
        wan1 = {"name": "MikroTik-ISP1-Indosat", "latency": round(random.uniform(78, 145), 1), "jitter": round(random.uniform(24, 48), 1), "loss": round(random.uniform(1.8, 4.5), 2)}
        wan2 = {"name": "MikroTik-ISP2-Remala", "latency": round(random.uniform(6, 14), 1), "jitter": round(random.uniform(1.1, 3.2), 1), "loss": 0.0}
    else:
        wan1 = {"name": "MikroTik-ISP1-Indosat", "latency": round(random.uniform(4, 11), 1), "jitter": round(random.uniform(0.8, 2.4), 1), "loss": 0.0}
        wan2 = {"name": "MikroTik-ISP2-Remala", "latency": round(random.uniform(12, 22), 1), "jitter": round(random.uniform(2.5, 5.5), 1), "loss": round(random.uniform(0.0, 0.2), 2)}

    profiles = ["REALTIME_VOICE_VIDEO", "CRITICAL_SECURITY_VPN", "BULK_BACKUP_TRAFFIC"]
    decisions = []

    for prof in profiles:
        c1 = compute_sla_cost(wan1["latency"], wan1["jitter"], wan1["loss"], prof)
        c2 = compute_sla_cost(wan2["latency"], wan2["jitter"], wan2["loss"], prof)

        topology = {
            "FortiGate-120G": {"ISP1-Indosat": c1, "ISP2-Remala": c2},
            "ISP1-Indosat": {"Cloud-DC-Jakarta": 2.0},
            "ISP2-Remala": {"Cloud-DC-Jakarta": 2.5},
            "Cloud-DC-Jakarta": {}
        }
        best_cost, best_path = dijkstra_best_path(topology, "FortiGate-120G", "Cloud-DC-Jakarta")
        decisions.append({
            "profile": prof,
            "indosat_cost": c1,
            "remala_cost": c2,
            "selected_wan": best_path[1],
            "total_path_cost": best_cost,
            "route_chain": " -> ".join(best_path)
        })

    return {"wan1": wan1, "wan2": wan2, "steering_table": decisions}
