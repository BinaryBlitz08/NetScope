import re

def main():
    with open("scanner/packet_sniffer.py", "r") as f:
        content = f.read()

    # 1. Update constructor signature
    content = content.replace(
        'bpf_filter: str = "ip or arp",',
        'bpf_filter: str = "ip or ip6 or arp",'
    )
    
    # 2. Update process_scapy_packet ignore rule
    content = content.replace(
        'if dst_mac == "ff:ff:ff:ff:ff:ff" or dst_mac.startswith("01:00:5e"):',
        'if dst_mac == "ff:ff:ff:ff:ff:ff" or dst_mac.startswith("01:00:5e") or dst_mac.startswith("33:33:"):'
    )

    # 3. Rewrite _ip_to_mac_hint
    old_hint = re.compile(r"    def _ip_to_mac_hint\(self, ip: str\) -> str \| None:.*", re.DOTALL)
    
    new_hint = """    def _ip_to_mac_hint(self, ip: str) -> str | None:
        try:
            if ":" in ip:
                if sys.platform == "win32":
                    output = subprocess.check_output(
                        ["netsh", "interface", "ipv6", "show", "neighbors"], text=True, timeout=3,
                        creationflags=subprocess.CREATE_NO_WINDOW
                    )
                    pattern = re.compile(r"([0-9a-fA-F:-]+)\\s+([0-9a-fA-F:-]{17})", re.IGNORECASE)
                    for match in pattern.finditer(output):
                        if ip == match.group(1).split("%")[0]:
                            return match.group(2).replace("-", ":").lower()
                elif sys.platform == "darwin":
                    output = subprocess.check_output(["ndp", "-n", ip], text=True, timeout=3)
                    match = re.search(r"([0-9a-fA-F:]{17})", output)
                    if match: return match.group(1).lower()
                else:
                    output = subprocess.check_output(["ip", "-6", "neigh", "show", "to", ip], text=True, timeout=3)
                    match = re.search(r"lladdr\\s+([0-9a-fA-F:]{17})", output)
                    if match: return match.group(1).lower()
            else:
                if sys.platform == "win32":
                    output = subprocess.check_output(
                        ["arp", "-a", ip], text=True, timeout=3,
                        creationflags=subprocess.CREATE_NO_WINDOW
                    )
                    match = re.search(
                        r"([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
                        output
                    )
                    if match: return match.group(1).replace("-", ":").lower()
                else:
                    output = subprocess.check_output(["arp", "-n", ip], text=True, timeout=3)
                    match = re.search(r"([0-9a-fA-F:]{17})", output)
                    if match: return match.group(1).lower()
        except Exception:
            pass
        return None"""
    
    content = old_hint.sub(new_hint, content)
    
    with open("scanner/packet_sniffer.py", "w") as f:
        f.write(content)

if __name__ == "__main__":
    main()
