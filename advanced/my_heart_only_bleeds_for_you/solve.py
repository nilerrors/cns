import socket
import ssl

host = "cns-test.idlab.uantwerpen.be"
port = 50021
sni  = "legacy.cns.local"

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.set_ciphers("DEFAULT:@SECLEVEL=0")

with socket.create_connection((host, port), timeout=10) as sock:
    with context.wrap_socket(sock, server_hostname=sni) as ssock:
        print("TLS version:", ssock.version())
        print("cipher     :", ssock.cipher())
        der = ssock.getpeercert(binary_form=True)

pem = ssl.DER_cert_to_PEM_cert(der)
with open("server.pem", "w") as f:
    f.write(pem)
print(pem)