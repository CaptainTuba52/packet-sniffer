import socket
import struct

# --- Pull local IP Address ---

try:
    HOST_IP = socket.gethostbyname(socket.gethostname()) # Get local IP address
except socket.gaierror: # Hostname cannot be resolved to an IP address
    print("Error: Could not get host IP. Check network connection.")
    exit()

print(f"Binding to host IP: {HOST_IP}")

# --- Create and bind socket ---

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP) # Create raw socket

    s.bind((HOST_IP, 0)) # Bind to local IP

    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1) # Include IP headers

    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON) # Enable promiscuous mode

    print("Socket created successfully. Entering main loop...")
except socket.error as msg: # Error is encountered
    print(f"Socket error: {msg}")
    print("Script must be run as Administrator.")
    exit()

# --- Main loop ---

try:
    while True:
        raw_data, addr = s.recvfrom(65535) # Wait for and receive packet

        print(f"\n--- New Packet ({len(raw_data)} bytes) ---")

        # --- Parsing ---
        try:
            ip_header_data = raw_data[0:20] # Header is first 20 bytes
            ip_header = struct.unpack('!BBHHHBBH4s4s', ip_header_data) # Format header

            protocol = ip_header[6] # Get protocol

            # Format source and destination IP
            src_ip = socket.inet_ntoa(ip_header[8])
            dest_ip = socket.inet_ntoa(ip_header[9])

            if protocol != 17: print(f"IP Packet: {src_ip} -> {dest_ip} | Protocol: {protocol}") # Print source/destination and protocol

            version_ihl = ip_header[0] # Get the IP header length (IHL)

            ihl = (version_ihl & 0x0F) * 4 # Use bitwise AND to get IHL, multiply by 4 for length in bytes

            if protocol == 6: # Protocol is TCP
                tcp_header_start = ihl # Starts after the IP header
                tcp_header_end = tcp_header_start + 20 # TCP header is 20 bytes

                tcp_header_data = raw_data[tcp_header_start:tcp_header_end]

                try:
                    tcp_header = struct.unpack('!HHLLH', tcp_header_data[:14])

                    src_port = tcp_header[0]
                    dest_port = tcp_header[1]

                    print(f" Protocol: TCP | Port: {src_port} -> {dest_port}")
                    
                except struct.error: # Error is encountered
                    print(" Could not parse TCP header.")
                    continue
            
            elif protocol == 17: # Protocol is UDP
                print(" Protocol: UDP (parsing not shown)")
            
        except struct.error: # Error is encountered
            print(" Error: Could not parse packet headers.")
            continue # Skip this packet and get the next one

except KeyboardInterrupt: # Stops sniffer on user interuption
    print("\nSniffer stopped. Disabling promiscuous mode...")

finally:
    # Disable promiscuous mode
    if 's' in locals():
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()
        print("Socket closed.")

exit()