import scapy.all as scapy
from scapy.arch.windows import get_windows_if_list
import os
import sys

print("--- SCAPY DEBUG INFO ---")
print(f"Python: {sys.version}")
print(f"Scapy: {scapy.VERSION}")

try:
    print("\nAttempting to show interfaces via scapy.get_if_list():")
    print(scapy.get_if_list())
except Exception as e:
    print(f"Error getting if_list: {e}")

try:
    print("\nAttempting to show windows interfaces:")
    for i in get_windows_if_list():
        print(f"  {i['name']} - {i['description']}")
except Exception as e:
    print(f"Error getting windows if list: {e}")

print("\nAttempting to sniff 1 packet...")
try:
    p = scapy.sniff(count=1, timeout=3)
    print(f"Sniff result: {p}")
    if len(p) > 0:
        print("SUCCESS: Sniffing works.")
    else:
        print("FAILURE: Timed out. No packets seen. (Check Npcap)")
except Exception as e:
    print(f"Usage Error: {e}")
