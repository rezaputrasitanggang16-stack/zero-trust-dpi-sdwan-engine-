def compile_zerotrust_policies() -> dict:
    """Mengompilasi matriks kebijakan Zero-Trust menjadi konfigurasi FortiOS, RouterOS, dan Meraki JSON."""
    matrix = [
        {"src_zone": "VLAN10_CORP (Posture: Compliant)", "dst_zone": "Cloud_SaaS_ERP", "proto_port": "TCP/443", "action": "ALLOW + SSL-DPI"},
        {"src_zone": "VLAN20_AV_CONF (Poly/IdeaHub)", "dst_zone": "WAN_SDWAN_VOICE", "proto_port": "UDP/5060,10000-20000", "action": "ALLOW + QoS-EF"},
        {"src_zone": "VLAN30_PHYS_SEC (Hikvision/AccessDoor)", "dst_zone": "NVR_Mgmt_Server", "proto_port": "TCP/8000,4370,554", "action": "ALLOW (Strict MAC-Bind)"},
        {"src_zone": "VLAN40_GUEST_WIFI", "dst_zone": "VLAN10_20_30_INTERNAL", "proto_port": "ANY", "action": "DENY + LOG_ALERT"},
        {"src_zone": "ANY_ZONE (Entropy > 4.6 on DNS)", "dst_zone": "EXTERNAL_DNS", "proto_port": "UDP_TCP/53", "action": "QUARANTINE_HOST"}
    ]

    fortigate_script = """# FortiGate 120G - Zero-Trust Micro-Segmentation Policy
config firewall policy
    edit 101
        set name "ZT_ISOLATE_GUEST_ALL_INTERNAL"
        set srcintf "vlan40_guest"
        set dstintf "vlan10_corp" "vlan20_av" "vlan30_sec"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set logtraffic all
    next
    edit 102
        set name "ZT_STRICT_CCTV_ACCESSDOOR"
        set srcintf "vlan30_sec"
        set dstintf "vlan10_corp"
        set srcaddr "GRP_HIKVISION_ACCESSDOOR"
        set dstaddr "SRV_NVR_CONTROLLER"
        set service "RTSP" "HIK_SDK_8000" "ZK_ACCESS_4370"
        set action accept
        set ips-sensor "high_security"
    next
end"""

    mikrotik_script = """# MikroTik Dual-ISP - Zero-Trust FastTrack & Bogon/Tunneling Shield
/ip firewall filter
add chain=forward src-address=192.168.40.0/24 dst-address=192.168.0.0/16 action=drop comment="ZT: Block Guest Lateral Movement"
add chain=forward protocol=tcp tcp-flags=fin,psh,urg action=drop comment="ZT: Drop XMAS Stealth Port Scan"
add chain=forward protocol=udp dst-port=53 content=".exfil." action=add-src-to-address-list address-list=ZT_QUARANTINE address-list-timeout=24h comment="ZT: Quarantine DNS Tunneling Host"
"""

    meraki_json = """{
  "meraki_l3_firewall_rules": [
    {"comment": "Zero-Trust: Deny Guest to CCTV & Server VLANs", "policy": "deny", "protocol": "any", "srcCidr": "192.168.40.0/24", "destCidr": "192.168.10.0/23"},
    {"comment": "Zero-Trust: Restrict RTSP Stream Only to NVR", "policy": "allow", "protocol": "tcp", "srcCidr": "192.168.30.0/24", "destCidr": "192.168.30.10/32", "destPort": "554,8000"}
  ]
}"""

    return {
        "matrix": matrix,
        "fortigate": fortigate_script,
        "mikrotik": mikrotik_script,
        "meraki": meraki_json
    }
