import pyshark

capture = pyshark.LiveCapture(interface='eth0')  # we may change this

print("Capturing packets...")

for packet in capture.sniff_continuously(packet_count=5):
    print(packet)
