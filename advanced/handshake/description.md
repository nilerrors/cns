Handshake

No Wi-Fi hardware is needed. handshake.pcap is a recorded WPA2-PSK session for SSID cns-lab: beacon, probe request/response, Open System authentication, association, then the complete four way handshake with ACKs. The M2 MIC is computed with the real PBKDF2 and PRF key hierarchy, and M3 carries an AES wrapped GTK.

    wordlist.txt -> candidate passphrases, one of which is correct

Recover the WPA2 passphrase, then use it to decrypt the protected HTTP response in handshake.pcap. The response body contains the flag.
