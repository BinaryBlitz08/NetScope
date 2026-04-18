import re

def main():
    with open("scanner/arp_scanner.py", "r") as f:
        content = f.read()

    # 1. Insert _ping_sweep_ipv6 and _parse_ndp_table before _parse_arp_table
    new_funcs = """def _ping_sweep_ipv6(iface: str) -> None:
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["ping", "-6", "-n", "2", "-w", "500", "ff02::1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
        elif sys.platform == "darwin":
            subprocess.run(
                ["ping6", "-c", "2", f"ff02::1%{iface}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4
            )
        else:
            subprocess.run(
                ["ping6", "-c", "2", "-I", iface, "ff02::1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4
            )
    except Exception:
        pass

def _parse_ndp_table() -> list[dict]:
    results = []
    try:
        if sys.platform == "win32":
            output = subprocess.check_output(
                ["netsh", "interface", "ipv6", "show", "neighbors"], text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            pattern = re.compile(
                r"([0-9a-fA-F:-]+)\\s+([0-9a-fA-F:-]{17})", re.IGNORECASE
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                mac = match.group(2).replace("-", ":").lower()
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
        elif sys.platform == "darwin":
            output = subprocess.check_output(
                ["ndp", "-an"], text=True, timeout=10
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)(?:%\\w+)?\\s+([0-9a-fA-F:]{17})",
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                mac = match.group(2).lower()
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
        else:
            output = subprocess.check_output(
                ["ip", "-6", "neigh"], text=True, timeout=10
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)\\s+dev.*?lladdr\\s+([0-9a-fA-F:]{17})"
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                mac = match.group(2).lower()
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
    except Exception as exc:
        logger.error("Failed to parse NDP table: %s", exc)
    return results

def _parse_arp_table()"""
    
    content = content.replace("def _parse_arp_table()", new_funcs)

    # 2. Fix __init__ IPv4 crash
    init_old = """        if self.subnet is None:
            raise RuntimeError(
                f"Interface '{self.iface}' has no IPv4 address. "
                "Connect to a network first."
            )
        self._local_ip = get_local_ip(self.iface)
        self._gateway_ip = get_gateway_ip()
        self._network = ipaddress.IPv4Network(self.subnet, strict=False)"""
        
    init_new = """        if self.subnet is None:
            logger.warning(f"Interface '{self.iface}' has no IPv4 address. Running IPv6-only via NDP.")
            self._network = None
        else:
            self._network = ipaddress.IPv4Network(self.subnet, strict=False)
        self._local_ip = get_local_ip(self.iface)
        self._gateway_ip = get_gateway_ip()"""
        
    content = content.replace(init_old, init_new)
    
    # 3. Rewrite scan_once
    scan_once_old_regex = re.compile(r"    def scan_once\(self\) -> list\[dict\]:.*?(?=    def start\(self\) -> None:)", re.DOTALL)
    
    scan_once_new = """    def scan_once(self) -> list[dict]:
        logger.debug("Network sweep → %s", self.subnet)
        t_start = time.perf_counter()
        
        if self._network:
            num_hosts = self._network.num_addresses - 2
            _broadcast_ping(self.subnet)
            if num_hosts <= 254:
                self._ping_sweep_all(timeout_ms=300)
            elif num_hosts <= 510:
                self._ping_sweep_all(timeout_ms=200)
            else:
                self._ping_sweep_smart()
                
        _ping_sweep_ipv6(self.iface)
        
        arp_entries = _parse_arp_table()
        ndp_entries = _parse_ndp_table()
        all_entries = arp_entries + ndp_entries
        
        t_elapsed = (time.perf_counter() - t_start) * 1000
        results = []
        known_macs_before = {d["mac"] for d in self.registry.get_all()}
        
        for entry in all_entries:
            ip = entry["ip"]
            mac = entry["mac"]
            
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                continue
                
            if ip == self._local_ip or ip_obj.is_multicast or (ip_obj.is_link_local and ip_obj.version == 4):
                continue
                
            is_new = mac not in known_macs_before
            self.registry.update_device(ip, mac, status="online")
            if is_new and self.on_new_device:
                self.on_new_device(ip, mac)
            results.append({"ip": ip, "mac": mac, "response_time_ms": 0.0})
            logger.debug("  Found: %-17s  %s", mac, ip)
            
        seen_macs = {r["mac"] for r in results}
        for dev in self.registry.get_online():
            if dev["mac"] not in seen_macs:
                self.registry.mark_offline(dev["mac"])
                logger.debug("  Offline: %s (%s)", dev["mac"], dev.get("ip", "unknown"))
                
        logger.info(
            "Network sweep complete — %d device(s) online in %.0f ms",
            len(results), t_elapsed,
        )
        return results

"""
    content = scan_once_old_regex.sub(scan_once_new, content)
    
    with open("scanner/arp_scanner.py", "w") as f:
        f.write(content)
        
if __name__ == "__main__":
    main()
