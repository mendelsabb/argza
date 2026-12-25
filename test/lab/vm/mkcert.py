# mkcert.py <out.pem> <common name> <days left (may be negative)>: a self-signed certificate for the TLS scenarios
import datetime, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
out, cn, days = sys.argv[1], sys.argv[2], int(sys.argv[3])
k = ec.generate_private_key(ec.SECP256R1())
now = datetime.datetime.now(datetime.timezone.utc)
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
     .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=80))
     .not_valid_after(now + datetime.timedelta(days=days, hours=12)).sign(k, hashes.SHA256()))
open(out, "wb").write(c.public_bytes(serialization.Encoding.PEM))
