"""Lab PKI: a local CA + a good leaf for localhost, and a deliberately bad self-signed leaf."""
import datetime as dt, ipaddress, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

out = sys.argv[1]
now = dt.datetime.now(dt.timezone.utc)
def key(bits): return rsa.generate_private_key(public_exponent=65537, key_size=bits)
def save(name, k, c, chain=b""):
    open(f"{out}/{name}.key", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    open(f"{out}/{name}.pem", "wb").write(c.public_bytes(serialization.Encoding.PEM) + chain)

cak = key(2048)
can = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RADIS VAPT Lab CA")])
ca = (x509.CertificateBuilder().subject_name(can).issuer_name(can).public_key(cak.public_key())
      .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
      .not_valid_after(now + dt.timedelta(days=3650))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
      .add_extension(x509.SubjectKeyIdentifier.from_public_key(cak.public_key()), critical=False)
      .sign(cak, hashes.SHA256()))
open(f"{out}/ca.pem", "wb").write(ca.public_bytes(serialization.Encoding.PEM))

gk = key(2048)
good = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(can).public_key(gk.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=200))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(gk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
        .sign(cak, hashes.SHA256()))
save("good", gk, good)

print("ok")
